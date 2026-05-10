/**
 * JARVIS Browser Bridge - VPS Server
 * WebSocket server for communication between JARVIS and Chrome Extension
 */

const WebSocket = require('ws');
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');

// ============================================
// CONFIGURATION
// ============================================

const CONFIG = {
  PORT: process.env.JARVIS_BRIDGE_PORT || 8765,
  HOST: process.env.JARVIS_BRIDGE_HOST || '0.0.0.0',
  SSL_ENABLED: process.env.JARVIS_BRIDGE_SSL === 'true',
  SSL_CERT: process.env.JARVIS_BRIDGE_SSL_CERT || '/etc/ssl/certs/server.crt',
  SSL_KEY: process.env.JARVIS_BRIDGE_SSL_KEY || '/etc/ssl/private/server.key',

  // Security
  AUTH_SECRET: process.env.JARVIS_AUTH_SECRET || crypto.randomBytes(32).toString('hex'),
  SESSION_TIMEOUT: 3600000, // 1 hour
  HEARTBEAT_TIMEOUT: 60000, // 1 minute

  // Limits
  MAX_CONNECTIONS: 100,
  MAX_MESSAGE_SIZE: 1024 * 1024, // 1MB
  RATE_LIMIT: 100, // messages per minute

  // Data paths
  DATA_DIR: process.env.JARVIS_DATA_DIR || './data',
  ALLOWLIST_FILE: 'allowlist.json',
  SESSIONS_FILE: 'sessions.json',
  LOGS_FILE: 'bridge.log'
};

// ============================================
// STATE MANAGEMENT
// ============================================

const state = {
  connections: new Map(), // deviceId -> WebSocket
  sessions: new Map(), // deviceId -> session
  pendingPairings: new Map(), // pairingCode -> deviceInfo
  allowlist: new Map(), // deviceId -> permissions
  rateLimits: new Map(), // deviceId -> { count, resetTime }
  commandQueue: new Map() // commandId -> { resolve, reject, timeout }
};

// ============================================
// INITIALIZATION
// ============================================

async function initialize() {
  console.log('[JARVIS Bridge] Initializing...');

  // Ensure data directory exists
  if (!fs.existsSync(CONFIG.DATA_DIR)) {
    fs.mkdirSync(CONFIG.DATA_DIR, { recursive: true });
  }

  // Load data
  await loadAllowlist();
  await loadSessions();

  // Start server
  startServer();

  // Setup cleanup interval
  setInterval(cleanupStaleConnections, 60000);

  console.log('[JARVIS Bridge] Ready');
  console.log(`[JARVIS Bridge] Auth Secret: ${CONFIG.AUTH_SECRET}`);
}

// ============================================
// DATA PERSISTENCE
// ============================================

async function loadAllowlist() {
  try {
    const filePath = path.join(CONFIG.DATA_DIR, CONFIG.ALLOWLIST_FILE);
    if (fs.existsSync(filePath)) {
      const data = JSON.parse(fs.readFileSync(filePath, 'utf8'));
      state.allowlist = new Map(Object.entries(data));
      console.log(`[JARVIS Bridge] Loaded ${state.allowlist.size} allowed devices`);
    }
  } catch (error) {
    console.error('[JARVIS Bridge] Error loading allowlist:', error);
  }
}

async function saveAllowlist() {
  try {
    const filePath = path.join(CONFIG.DATA_DIR, CONFIG.ALLOWLIST_FILE);
    const data = Object.fromEntries(state.allowlist);
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
  } catch (error) {
    console.error('[JARVIS Bridge] Error saving allowlist:', error);
  }
}

async function loadSessions() {
  try {
    const filePath = path.join(CONFIG.DATA_DIR, CONFIG.SESSIONS_FILE);
    if (fs.existsSync(filePath)) {
      const data = JSON.parse(fs.readFileSync(filePath, 'utf8'));
      state.sessions = new Map(Object.entries(data));
      console.log(`[JARVIS Bridge] Loaded ${state.sessions.size} sessions`);
    }
  } catch (error) {
    console.error('[JARVIS Bridge] Error loading sessions:', error);
  }
}

async function saveSessions() {
  try {
    const filePath = path.join(CONFIG.DATA_DIR, CONFIG.SESSIONS_FILE);
    const data = Object.fromEntries(state.sessions);
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
  } catch (error) {
    console.error('[JARVIS Bridge] Error saving sessions:', error);
  }
}

function log(message, level = 'INFO') {
  const timestamp = new Date().toISOString();
  const logLine = `[${timestamp}] [${level}] ${message}\n`;

  // Console
  console.log(`[${level}] ${message}`);

  // File
  try {
    const logPath = path.join(CONFIG.DATA_DIR, CONFIG.LOGS_FILE);
    fs.appendFileSync(logPath, logLine);
  } catch (error) {
    // Ignore log errors
  }
}

// ============================================
// HTTP SERVER
// ============================================

function startServer() {
  const server = createServer();
  const wss = new WebSocket.Server({
    server,
    maxReceivedMessageSize: CONFIG.MAX_MESSAGE_SIZE
  });

  wss.on('connection', handleConnection);

  server.listen(CONFIG.PORT, CONFIG.HOST, () => {
    console.log(`[JARVIS Bridge] Server started on ${CONFIG.HOST}:${CONFIG.PORT}`);
    console.log(`[JARVIS Bridge] WebSocket endpoint: ws${CONFIG.SSL_ENABLED ? 's' : ''}://${CONFIG.HOST}:${CONFIG.PORT}/ws`);
  });
}

function createServer() {
  const requestHandler = (req, res) => {
    // Health check
    if (req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        status: 'ok',
        connections: state.connections.size,
        sessions: state.sessions.size,
        uptime: process.uptime()
      }));
      return;
    }

    // Pairing endpoint
    if (req.url === '/pair' && req.method === 'POST') {
      handlePairingRequest(req, res);
      return;
    }

    // Command endpoint (for JARVIS)
    if (req.url === '/command' && req.method === 'POST') {
      handleCommandRequest(req, res);
      return;
    }

    // Default
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  };

  if (CONFIG.SSL_ENABLED) {
    const options = {
      cert: fs.readFileSync(CONFIG.SSL_CERT),
      key: fs.readFileSync(CONFIG.SSL_KEY)
    };
    return https.createServer(options, requestHandler);
  }

  return http.createServer(requestHandler);
}

// ============================================
// WEBSOCKET HANDLERS
// ============================================

function handleConnection(ws, req) {
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
  const deviceId = new URL(req.url, `http://${req.headers.host}`).searchParams.get('deviceId');

  log(`New connection from ${ip} (Device: ${deviceId || 'unknown'})`);

  // Check connection limit
  if (state.connections.size >= CONFIG.MAX_CONNECTIONS) {
    log('Connection rejected: Max connections reached', 'WARN');
    ws.close(1013, 'Server busy');
    return;
  }

  // Setup connection
  ws.ip = ip;
  ws.deviceId = deviceId;
  ws.isAlive = true;
  ws.lastActivity = Date.now();

  // Event handlers
  ws.on('message', (data) => handleMessage(ws, data));
  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('close', () => handleDisconnect(ws));
  ws.on('error', (error) => handleError(ws, error));

  // Store connection
  if (deviceId) {
    state.connections.set(deviceId, ws);
  }
}

function handleDisconnect(ws) {
  const { deviceId } = ws;

  if (deviceId && state.connections.has(deviceId)) {
    state.connections.delete(deviceId);
    log(`Device disconnected: ${deviceId}`);

    // Notify JARVIS
    broadcastToJarvis({
      type: 'device_disconnected',
      deviceId,
      timestamp: Date.now()
    });
  }
}

function handleError(ws, error) {
  log(`WebSocket error: ${error.message}`, 'ERROR');
  ws.close(1011, 'Internal error');
}

// ============================================
// MESSAGE HANDLING
// ============================================

async function handleMessage(ws, data) {
  const startTime = Date.now();

  try {
    // Check rate limit
    if (!checkRateLimit(ws.deviceId)) {
      sendError(ws, null, 'Rate limit exceeded');
      return;
    }

    // Parse message
    const message = JSON.parse(data.toString());
    const { type, payload, commandId } = message;

    ws.lastActivity = Date.now();

    log(`Received: ${type} from ${ws.deviceId || 'unauthenticated'}`);

    // Route message
    switch (type) {
      case 'pair_request':
        await handlePairRequest(ws, message);
        break;

      case 'authenticate':
        await handleAuthenticate(ws, message);
        break;

      case 'heartbeat':
        handleHeartbeat(ws, message);
        break;

      case 'command_response':
        handleCommandResponse(ws, message);
        break;

      case 'tab_update':
      case 'tab_created':
      case 'tab_removed':
      case 'tab_activated':
        await handleTabEvent(ws, message);
        break;

      case 'jarvis_command':
        await handleJarvisCommand(ws, message);
        break;

      default:
        log(`Unknown message type: ${type}`, 'WARN');
        sendError(ws, commandId, `Unknown message type: ${type}`);
    }

    log(`Processed ${type} in ${Date.now() - startTime}ms`);

  } catch (error) {
    log(`Message handling error: ${error.message}`, 'ERROR');
    sendError(ws, null, error.message);
  }
}

// ============================================
// AUTHENTICATION & PAIRING
// ============================================

async function handlePairRequest(ws, message) {
  const { deviceId, deviceName, pairingCode } = message;

  // Validate
  if (!deviceId) {
    sendError(ws, null, 'Device ID required');
    return;
  }

  // Check if already paired
  if (state.allowlist.has(deviceId)) {
    // Auto-authenticate
    const sessionToken = generateSessionToken(deviceId);

    state.sessions.set(deviceId, {
      token: sessionToken,
      deviceName,
      createdAt: Date.now(),
      lastActivity: Date.now()
    });

    await saveSessions();

    sendToClient(ws, {
      type: 'pair_response',
      success: true,
      sessionToken,
      message: 'Device already paired'
    });

    log(`Auto-authenticated paired device: ${deviceId}`);
    return;
  }

  // Generate pairing code if not provided
  if (!pairingCode) {
    pairingCode = generatePairingCode();
    state.pendingPairings.set(pairingCode, {
      deviceId,
      deviceName,
      createdAt: Date.now()
    });

    sendToClient(ws, {
      type: 'pair_response',
      success: false,
      requiresConfirmation: true,
      pairingCode,
      message: 'Waiting for pairing confirmation'
    });

    log(`Pending pairing: ${pairingCode} for ${deviceId}`);
  }
}

async function handleAuthenticate(ws, message) {
  const { deviceId, sessionToken } = message;

  // Validate
  if (!deviceId || !sessionToken) {
    sendError(ws, null, 'Device ID and session token required');
    return;
  }

  // Check session
  const session = state.sessions.get(deviceId);

  if (!session || session.token !== sessionToken) {
    sendError(ws, null, 'Invalid session');
    return;
  }

  // Check expiry
  if (Date.now() - session.createdAt > CONFIG.SESSION_TIMEOUT) {
    state.sessions.delete(deviceId);
    await saveSessions();
    sendError(ws, null, 'Session expired');
    return;
  }

  // Update session
  session.lastActivity = Date.now();
  ws.deviceId = deviceId;
  ws.authenticated = true;
  state.connections.set(deviceId, ws);

  sendToClient(ws, {
    type: 'auth_response',
    success: true,
    message: 'Authenticated'
  });

  log(`Device authenticated: ${deviceId}`);
}

// ============================================
// HTTP ENDPOINTS
// ============================================

async function handlePairingRequest(req, res) {
  let body = '';
  req.on('data', chunk => { body += chunk.toString(); });
  req.on('end', async () => {
    try {
      const { pairingCode, authSecret } = JSON.parse(body);

      // Check auth
      if (authSecret !== CONFIG.AUTH_SECRET) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Unauthorized' }));
        return;
      }

      // Check pending pairing
      const pending = state.pendingPairings.get(pairingCode);

      if (!pending) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Pairing code not found' }));
        return;
      }

      // Approve pairing
      state.allowlist.set(pending.deviceId, {
        deviceName: pending.deviceName,
        pairedAt: Date.now(),
        permissions: ['navigate', 'click', 'type', 'scroll', 'screenshot', 'get_dom']
      });

      await saveAllowlist();
      state.pendingPairings.delete(pairingCode);

      // Generate session
      const sessionToken = generateSessionToken(pending.deviceId);

      state.sessions.set(pending.deviceId, {
        token: sessionToken,
        deviceName: pending.deviceName,
        createdAt: Date.now(),
        lastActivity: Date.now()
      });

      await saveSessions();

      // Notify device
      const ws = state.connections.get(pending.deviceId);
      if (ws) {
        sendToClient(ws, {
          type: 'pair_response',
          success: true,
          sessionToken,
          message: 'Device paired successfully'
        });
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        success: true,
        deviceId: pending.deviceId,
        sessionToken
      }));

      log(`Device paired: ${pending.deviceId}`);

    } catch (error) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: error.message }));
    }
  });
}

async function handleCommandRequest(req, res) {
  let body = '';
  req.on('data', chunk => { body += chunk.toString(); });
  req.on('end', async () => {
    try {
      const { authSecret, deviceId, action, payload } = JSON.parse(body);

      // Check auth
      if (authSecret !== CONFIG.AUTH_SECRET) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Unauthorized' }));
        return;
      }

      // Check device connection
      const ws = state.connections.get(deviceId);

      if (!ws) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Device not connected' }));
        return;
      }

      // Generate command ID
      const commandId = generateCommandId();

      // Send command to device
      sendToClient(ws, {
        type: 'command',
        commandId,
        action,
        payload,
        timestamp: Date.now()
      });

      // Wait for response
      const response = await waitForCommandResponse(commandId, 30000);

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(response));

    } catch (error) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: error.message }));
    }
  });
}

// ============================================
// COMMAND EXECUTION
// ============================================

function handleCommandResponse(ws, message) {
  const { commandId, success, result, error } = message;

  if (state.commandQueue.has(commandId)) {
    const { resolve, reject } = state.commandQueue.get(commandId);
    state.commandQueue.delete(commandId);

    if (success) {
      resolve(result);
    } else {
      reject(new Error(error));
    }
  }
}

async function waitForCommandResponse(commandId, timeout = 30000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      state.commandQueue.delete(commandId);
      reject(new Error('Command timeout'));
    }, timeout);

    state.commandQueue.set(commandId, {
      resolve: (result) => {
        clearTimeout(timer);
        resolve(result);
      },
      reject: (error) => {
        clearTimeout(timer);
        reject(error);
      },
      timeout: timer
    });
  });
}

// ============================================
// TAB EVENTS
// ============================================

async function handleTabEvent(ws, message) {
  const { type, tabId, url, title, timestamp } = message;

  log(`Tab event: ${type} - ${tabId || 'N/A'} - ${url || 'N/A'}`);

  // Broadcast to JARVIS connections
  broadcastToJarvis({
    type,
    deviceId: ws.deviceId,
    tabId,
    url,
    title,
    timestamp
  });
}

// ============================================
// JARVIS COMMANDS
// ============================================

async function handleJarvisCommand(ws, message) {
  const { deviceId, action, payload } = message;

  // Check if device is connected
  const targetWs = state.connections.get(deviceId);

  if (!targetWs) {
    sendError(ws, null, 'Device not connected');
    return;
  }

  // Generate command ID
  const commandId = generateCommandId();

  // Forward command to device
  sendToClient(targetWs, {
    type: 'command',
    commandId,
    action,
    payload,
    timestamp: Date.now()
  });

  // Track command
  state.commandQueue.set(commandId, {
    ws,
    timestamp: Date.now()
  });

  log(`Command sent to ${deviceId}: ${action}`);
}

// ============================================
// HEARTBEAT
// ============================================

function handleHeartbeat(ws, message) {
  ws.isAlive = true;
  ws.lastActivity = Date.now();

  // Update session
  if (ws.deviceId && state.sessions.has(ws.deviceId)) {
    const session = state.sessions.get(ws.deviceId);
    session.lastActivity = Date.now();
  }

  sendToClient(ws, {
    type: 'heartbeat_ack',
    timestamp: Date.now()
  });
}

// ============================================
// UTILITY FUNCTIONS
// ============================================

function sendToClient(ws, message) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(message));
  }
}

function sendError(ws, commandId, error) {
  sendToClient(ws, {
    type: 'error',
    commandId,
    error,
    timestamp: Date.now()
  });
}

function broadcastToJarvis(message) {
  // In production, this would send to connected JARVIS instances
  // For now, just log it
  log(`Broadcast to JARVIS: ${JSON.stringify(message)}`);
}

function generatePairingCode() {
  return Math.random().toString(36).substring(2, 6).toUpperCase() +
         Math.random().toString(36).substring(2, 6).toUpperCase();
}

function generateSessionToken(deviceId) {
  return crypto.createHash('sha256')
    .update(deviceId + Date.now() + Math.random())
    .digest('hex');
}

function generateCommandId() {
  return 'cmd_' + crypto.randomUUID();
}

function checkRateLimit(deviceId) {
  if (!deviceId) return true;

  const now = Date.now();
  const limit = state.rateLimits.get(deviceId) || { count: 0, resetTime: now + 60000 };

  // Reset if minute passed
  if (now > limit.resetTime) {
    limit.count = 0;
    limit.resetTime = now + 60000;
  }

  // Check limit
  if (limit.count >= CONFIG.RATE_LIMIT) {
    return false;
  }

  // Increment
  limit.count++;
  state.rateLimits.set(deviceId, limit);

  return true;
}

function cleanupStaleConnections() {
  const now = Date.now();

  // Clean up expired sessions
  for (const [deviceId, session] of state.sessions) {
    if (now - session.lastActivity > CONFIG.SESSION_TIMEOUT) {
      state.sessions.delete(deviceId);
      log(`Session expired: ${deviceId}`);
    }
  }

  // Clean up pending pairings
  for (const [code, pending] of state.pendingPairings) {
    if (now - pending.createdAt > 300000) { // 5 minutes
      state.pendingPairings.delete(code);
      log(`Pairing expired: ${code}`);
    }
  }

  // Clean up old commands
  for (const [commandId, cmd] of state.commandQueue) {
    if (now - cmd.timestamp > 60000) { // 1 minute
      state.commandQueue.delete(commandId);
    }
  }

  saveSessions();
}

// ============================================
// PROCESS HANDLERS
// ============================================

process.on('SIGINT', () => {
  log('Shutting down...', 'INFO');

  // Save data
  saveAllowlist();
  saveSessions();

  // Close all connections
  for (const ws of state.connections.values()) {
    ws.close(1001, 'Server shutdown');
  }

  process.exit(0);
});

process.on('uncaughtException', (error) => {
  log(`Uncaught exception: ${error.message}`, 'ERROR');
  console.error(error);
});

process.on('unhandledRejection', (reason) => {
  log(`Unhandled rejection: ${reason}`, 'ERROR');
  console.error(reason);
});

// ============================================
// START
// ============================================

initialize();