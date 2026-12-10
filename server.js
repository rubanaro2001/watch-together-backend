const http = require('http');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const { Server } = require('socket.io');

const PORT = process.env.PORT || 5000;
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN || '*';
const HOST_RECONNECT_GRACE_MS = Number(process.env.HOST_RECONNECT_GRACE_MS || 300000);
const SERVER_SECRET =
  process.env.HOST_TOKEN_SECRET || crypto.randomBytes(32).toString('hex');

const app = express();
app.disable('x-powered-by');
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
});
app.use(cors({ origin: CLIENT_ORIGIN }));
app.use(express.json({ limit: '16kb' }));

const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: CLIENT_ORIGIN,
    methods: ['GET', 'POST'],
  },
  maxHttpBufferSize: 64 * 1024,
  pingTimeout: 30000,
  pingInterval: 15000,
});

/**
 * Active rooms keyed by 4-digit numeric room code.
 * Value: {
 *   hostId: string,
 *   viewers: Set<string>,
 *   hasVideo: boolean,
 *   videoName: string,
 *   playbackState: { isPlaying: boolean, currentTime: number, playbackRate: number, updatedAt: number }
 * }
 */
const rooms = new Map();

/** Reverse index mapping socket.id -> { roomCode, role: 'host' | 'viewer' } */
const socketRoomMap = new Map();

/** Rate-limit buckets keyed by ip/socket/phone */
const failedJoinAttempts = new Map();
const createRoomAttempts = new Map();
const chatRateBuckets = new Map();
const otpRequestIpBuckets = new Map();
const otpRequestPhoneBuckets = new Map();

/** Active OTP challenges keyed by challengeId (5 min TTL, single-use) */
const otpChallenges = new Map();
const OTP_TTL_MS = 5 * 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;

function getHttpClientIp(req) {
  const fwd = req.headers?.['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

function normalizePhoneInput(rawPhone) {
  if (typeof rawPhone !== 'string') return '';
  const trimmed = rawPhone.trim();
  const hasPlus = trimmed.startsWith('+');
  const digits = trimmed.replace(/\D/g, '');
  if (digits.length < 10 || digits.length > 15) return '';
  if (!hasPlus && digits.length === 10) {
    return `+91${digits}`;
  }
  return `+${digits}`;
}

function maskPhoneNumber(normalizedPhone) {
  if (!normalizedPhone || normalizedPhone.length < 6) return normalizedPhone;
  const tail = normalizedPhone.slice(-4);
  const prefix = normalizedPhone.slice(0, Math.min(3, normalizedPhone.length - 4));
  return `${prefix} ****${tail}`;
}

function hashOtpCode(challengeId, otpCode) {
  return crypto
    .createHmac('sha256', SERVER_SECRET)
    .update(`${challengeId}:${otpCode}`)
    .digest('hex');
}

function issueAuthToken(normalizedPhone) {
  const payload = Buffer.from(
    JSON.stringify({ phone: normalizedPhone, iat: Date.now() })
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SERVER_SECRET)
    .update(payload)
    .digest('hex');
  return `${payload}.${sig}`;
}

function purgeExpiredOtpChallenges() {
  const now = Date.now();
  for (const [id, entry] of otpChallenges.entries()) {
    if (now > entry.expiresAt) {
      otpChallenges.delete(id);
    }
  }
}

function getClientIp(socket) {
  const fwd = socket.handshake?.headers?.['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return socket.handshake?.address || socket.id;
}

function isRateLimited(bucketMap, key, limit, windowMs) {
  const now = Date.now();
  const entry = bucketMap.get(key);
  if (!entry || now > entry.resetAt) {
    bucketMap.set(key, { count: 1, resetAt: now + windowMs });
    return false;
  }
  entry.count += 1;
  return entry.count > limit;
}

function checkRateLimitOnly(bucketMap, key, limit) {
  const now = Date.now();
  const entry = bucketMap.get(key);
  if (!entry || now > entry.resetAt) return false;
  return entry.count >= limit;
}

function recordFailure(bucketMap, key, windowMs) {
  const now = Date.now();
  const entry = bucketMap.get(key);
  if (!entry || now > entry.resetAt) {
    bucketMap.set(key, { count: 1, resetAt: now + windowMs });
    return;
  }
  entry.count += 1;
}

function sanitizeLabel(value, fallback, maxLen = 24) {
  if (typeof value !== 'string') return fallback;
  const cleaned = value.replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, maxLen);
  return cleaned || fallback;
}

function issueHostSecret(roomCode) {
  const nonce = crypto.randomBytes(16).toString('hex');
  const sig = crypto
    .createHmac('sha256', SERVER_SECRET)
    .update(`${roomCode}:${nonce}`)
    .digest('hex');
  return `${nonce}.${sig}`;
}

function verifyHostSecret(roomCode, candidateSecret) {
  if (typeof candidateSecret !== 'string') return false;
  const parts = candidateSecret.split('.');
  if (parts.length !== 2) return false;
  const [nonce, sig] = parts;
  if (!/^[a-f0-9]{32}$/.test(nonce) || !/^[a-f0-9]{64}$/.test(sig)) return false;

  const expectedSig = crypto
    .createHmac('sha256', SERVER_SECRET)
    .update(`${roomCode}:${nonce}`)
    .digest('hex');

  const sigBuf = Buffer.from(sig, 'hex');
  const expectedBuf = Buffer.from(expectedSig, 'hex');
  if (sigBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(sigBuf, expectedBuf);
}

function generateUniqueRoomCode() {
  if (rooms.size >= 9000) {
    return null;
  }
  let code;
  do {
    code = crypto.randomInt(1000, 10000).toString();
  } while (rooms.has(code));
  return code;
}

function getRoomSummary(roomCode, room) {
  const hostMembership = socketRoomMap.get(room.hostId);
  const hostName = hostMembership?.displayName || room.hostName || 'Host';
  const participants = [
    { id: room.hostId, name: hostName, role: 'host' },
  ];

  for (const viewerId of room.viewers) {
    const viewerMembership = socketRoomMap.get(viewerId);
    participants.push({
      id: viewerId,
      name: viewerMembership?.displayName || 'Viewer',
      role: 'viewer',
    });
  }

  return {
    roomCode,
    roomName: room.roomName || '',
    isPublic: Boolean(room.isPublic),
    viewerCount: room.viewers.size,
    participants,
    isLocked: Boolean(room.isLocked),
    hasVideo: room.hasVideo,
    videoName: room.videoName,
    sourceType: room.sourceType || 'local',
    sourceId: room.sourceId || '',
    playbackState: room.playbackState,
  };
}

function getPublicRoomsList() {
  const list = [];
  for (const [roomCode, room] of rooms.entries()) {
    if (!room.isPublic || room.isLocked) continue;
    list.push({
      roomCode,
      roomName: room.roomName || `Room ${roomCode}`,
      hostName: room.hostName || 'Host',
      viewerCount: room.viewers.size,
      hasVideo: Boolean(room.hasVideo),
      sourceType: room.sourceType || 'local',
    });
  }
  return list;
}

function pushRoomMessage(roomCode, room, message) {
  room.messages.push(message);
  if (room.messages.length > 100) {
    room.messages.shift();
  }
  io.to(roomCode).emit('chat-message', message);
}

function createSystemMessage(text) {
  return {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    senderId: 'system',
    senderName: 'System',
    role: 'system',
    text,
    type: 'system',
    timestamp: Date.now(),
  };
}

function closeRoom(roomCode, reasonMessage) {
  const room = rooms.get(roomCode);
  if (!room) return;
  if (room.closeTimer) {
    clearTimeout(room.closeTimer);
    room.closeTimer = null;
  }

  io.to(roomCode).emit('room-closed', {
    message: reasonMessage || 'The host ended the watch party.',
  });
  for (const viewerId of room.viewers) {
    socketRoomMap.delete(viewerId);
    const viewerSocket = io.sockets.sockets.get(viewerId);
    if (viewerSocket) {
      viewerSocket.leave(roomCode);
    }
  }
  rooms.delete(roomCode);
  if (room.isPublic) {
    io.emit('public-rooms-updated', getPublicRoomsList());
  }
  console.log(`Room ${roomCode} closed.`);
}

function removeSocketFromRoom(socket, { immediate = false } = {}) {
  const membership = socketRoomMap.get(socket.id);
  if (!membership) return;

  const { roomCode, role, displayName } = membership;
  socketRoomMap.delete(socket.id);
  socket.leave(roomCode);

  const room = rooms.get(roomCode);
  if (!room) return;

  if (role === 'host') {
    if (room.hostId !== socket.id) return;

    if (immediate || HOST_RECONNECT_GRACE_MS <= 0) {
      closeRoom(roomCode, 'The host ended the watch party.');
      return;
    }

    if (room.closeTimer) {
      clearTimeout(room.closeTimer);
    }
    pushRoomMessage(
      roomCode,
      room,
      createSystemMessage('Host refreshed or disconnected. Waiting for host to reconnect...')
    );
    room.closeTimer = setTimeout(() => {
      closeRoom(roomCode, 'The host ended the watch party.');
    }, HOST_RECONNECT_GRACE_MS);
    console.log(`Host ${socket.id} disconnected from ${roomCode}; waiting ${HOST_RECONNECT_GRACE_MS}ms for refresh/reconnect.`);
    return;
  }

  room.viewers.delete(socket.id);
  io.to(room.hostId).emit('viewer-left', {
    viewerId: socket.id,
    viewerCount: room.viewers.size,
  });
  io.to(roomCode).emit('room-updated', getRoomSummary(roomCode, room));
  pushRoomMessage(
    roomCode,
    room,
    createSystemMessage(`${displayName || 'A viewer'} left the watch party.`)
  );
  console.log(`Viewer ${socket.id} left room ${roomCode}.`);
}

function formatUptime(totalSeconds) {
  const hrs = Math.floor(totalSeconds / 3600);
  const mins = Math.floor((totalSeconds % 3600) / 60);
  const secs = Math.floor(totalSeconds % 60);
  if (hrs > 0) return `${hrs}h ${mins}m ${secs}s`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

function getDashboardData() {
  return {
    port: PORT,
    uptimeSeconds: Math.floor(process.uptime()),
    uptimeFormatted: formatUptime(process.uptime()),
    nodeVersion: process.version,
    checkedAt: new Date().toLocaleTimeString(),
  };
}

app.get('/', (_req, res) => {
  res.render('index', getDashboardData());
});

app.get('/health', (_req, res) => {
  const data = getDashboardData();
  res.json({
    status: 'ok',
    uptimeSeconds: data.uptimeSeconds,
    uptimeFormatted: data.uptimeFormatted,
    checkedAt: data.checkedAt,
  });
});

app.post('/api/auth/request-otp', async (req, res) => {
  purgeExpiredOtpChallenges();

  const clientIp = getHttpClientIp(req);
  if (isRateLimited(otpRequestIpBuckets, clientIp, 10, 300000)) {
    return res.status(429).json({
      ok: false,
      error: 'Too many OTP requests from this network. Please wait a few minutes.',
    });
  }

  const normalizedPhone = normalizePhoneInput(req.body?.phone);
  if (!normalizedPhone) {
    return res.status(400).json({
      ok: false,
      error: 'Please enter a valid mobile number (10 to 15 digits).',
    });
  }

  if (isRateLimited(otpRequestPhoneBuckets, normalizedPhone, 5, 300000)) {
    return res.status(429).json({
      ok: false,
      error: 'OTP limit reached for this number. Please try again in 5 minutes.',
    });
  }

  const challengeId = crypto.randomBytes(16).toString('hex');
  const otpCode = crypto.randomInt(1000, 10000).toString();
  const codeHash = hashOtpCode(challengeId, otpCode);
  otpChallenges.set(challengeId, {
    phone: normalizedPhone,
    codeHash,
    attempts: 0,
    expiresAt: Date.now() + OTP_TTL_MS,
  });

  const webhookUrl = process.env.SMS_WEBHOOK_URL;
  if (webhookUrl) {
    try {
      const hookRes = await fetch(webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ phone: normalizedPhone, otp: otpCode }),
      });
      if (!hookRes.ok) {
        otpChallenges.delete(challengeId);
        return res.status(502).json({
          ok: false,
          error: 'Could not deliver OTP SMS right now. Please try again.',
        });
      }
      return res.json({
        ok: true,
        challengeId,
        phone: normalizedPhone,
        maskedPhone: maskPhoneNumber(normalizedPhone),
        expiresInSeconds: OTP_TTL_MS / 1000,
        deliveryMode: 'sms',
      });
    } catch {
      otpChallenges.delete(challengeId);
      return res.status(502).json({
        ok: false,
        error: 'SMS service unavailable. Please try again shortly.',
      });
    }
  }

  // Real-time in-app toast delivery when no external SMS provider is configured
  const targetSocketId =
    typeof req.body?.socketId === 'string' ? req.body.socketId.trim() : '';
  if (targetSocketId) {
    const targetSocket = io.sockets.sockets.get(targetSocketId);
    if (targetSocket) {
      targetSocket.emit('otp-toast', {
        challengeId,
        phone: normalizedPhone,
        maskedPhone: maskPhoneNumber(normalizedPhone),
        otp: otpCode,
        expiresInSeconds: OTP_TTL_MS / 1000,
      });
    }
  }

  return res.json({
    ok: true,
    challengeId,
    phone: normalizedPhone,
    maskedPhone: maskPhoneNumber(normalizedPhone),
    expiresInSeconds: OTP_TTL_MS / 1000,
    deliveryMode: 'toast',
    otp: otpCode,
    demoOtp: otpCode,
  });
});

app.post('/api/auth/verify-otp', (req, res) => {
  purgeExpiredOtpChallenges();

  const challengeId =
    typeof req.body?.challengeId === 'string' ? req.body.challengeId.trim() : '';
  const normalizedPhone = normalizePhoneInput(req.body?.phone);
  const otpCode = typeof req.body?.otp === 'string' ? req.body.otp.trim() : '';

  if (!challengeId || !normalizedPhone || !/^\d{4}$/.test(otpCode)) {
    return res.status(400).json({
      ok: false,
      error: 'Please enter the complete 4-digit OTP.',
    });
  }

  const challenge = otpChallenges.get(challengeId);
  if (!challenge || challenge.phone !== normalizedPhone) {
    return res.status(400).json({
      ok: false,
      error: 'OTP session expired or invalid. Please request a new OTP.',
    });
  }

  if (Date.now() > challenge.expiresAt) {
    otpChallenges.delete(challengeId);
    return res.status(400).json({
      ok: false,
      error: 'OTP expired. Please resend a new code.',
    });
  }

  challenge.attempts += 1;
  if (challenge.attempts > OTP_MAX_ATTEMPTS) {
    otpChallenges.delete(challengeId);
    return res.status(429).json({
      ok: false,
      error: 'Too many incorrect OTP attempts. Please request a new OTP.',
    });
  }

  const candidateHash = hashOtpCode(challengeId, otpCode);
  const expectedBuf = Buffer.from(challenge.codeHash, 'hex');
  const candidateBuf = Buffer.from(candidateHash, 'hex');

  if (
    expectedBuf.length !== candidateBuf.length ||
    !crypto.timingSafeEqual(expectedBuf, candidateBuf)
  ) {
    return res.status(401).json({
      ok: false,
      error: 'Incorrect OTP. Please check the digits and try again.',
    });
  }

  otpChallenges.delete(challengeId);
  const authToken = issueAuthToken(normalizedPhone);

  return res.json({
    ok: true,
    phone: normalizedPhone,
    maskedPhone: maskPhoneNumber(normalizedPhone),
    authToken,
  });
});

const YOUTUBE_CATEGORY_CONFIG = {
  movies: { categoryId: '1', searchQuery: 'full movies free official HD' },
  music: { categoryId: '10', searchQuery: 'official music video 4K' },
  gaming: { categoryId: '20', searchQuery: 'gaming trailer gameplay 4K' },
};
const YOUTUBE_CACHE_TTL_MS = 5 * 60 * 1000;
const youtubeCache = new Map();
const youtubeQueryBuckets = new Map();

function formatCompactViews(rawCount) {
  const num = Number(rawCount);
  if (!Number.isFinite(num) || num <= 0) return '';
  if (num >= 1_000_000_000) return `${(num / 1_000_000_000).toFixed(1).replace(/\.0$/, '')}B views`;
  if (num >= 1_000_000) return `${(num / 1_000_000).toFixed(1).replace(/\.0$/, '')}M views`;
  if (num >= 1_000) return `${(num / 1_000).toFixed(1).replace(/\.0$/, '')}K views`;
  return `${num} views`;
}

function formatIsoDuration(iso) {
  if (typeof iso !== 'string') return '';
  const m = iso.match(/PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?/);
  if (!m) return '';
  const hrs = Number(m[1] || 0);
  const mins = Number(m[2] || 0);
  const secs = Number(m[3] || 0);
  if (hrs > 0) {
    return `${hrs}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  }
  return `${mins}:${String(secs).padStart(2, '0')}`;
}

function normalizeYouTubeViewsText(rawText) {
  if (!rawText || typeof rawText !== 'string') return '';
  const clean = rawText.trim();
  if (!clean) return '';
  return clean.toLowerCase().includes('view') ? clean : `${clean} views`;
}

function extractVideosFromYtInitialData(data, limit = 20) {
  const items = [];
  const seen = new Set();
  const stack = [data];

  while (stack.length > 0 && items.length < limit) {
    const node = stack.pop();
    if (!node || typeof node !== 'object') continue;
    if (node.videoRenderer && node.videoRenderer.videoId) {
      const v = node.videoRenderer;
      const dur = v.lengthText?.simpleText || '';
      if (dur && !seen.has(v.videoId)) {
        seen.add(v.videoId);
        const title =
          (v.title?.runs || []).map((r) => r.text).join('') ||
          v.title?.simpleText ||
          'YouTube Video';
        const channel =
          (v.ownerText?.runs || []).map((r) => r.text).join('') ||
          (v.longBylineText?.runs || []).map((r) => r.text).join('') ||
          'YouTube';
        const views = normalizeYouTubeViewsText(
          v.shortViewCountText?.simpleText || v.viewCountText?.simpleText || ''
        );
        const publishedAt = v.publishedTimeText?.simpleText || '';
        items.push({
          id: v.videoId,
          title,
          channel,
          views,
          publishedAt,
          duration: dur,
          thumbnail: `https://i.ytimg.com/vi/${v.videoId}/hqdefault.jpg`,
        });
      }
      continue;
    }

    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i -= 1) {
        stack.push(node[i]);
      }
    } else {
      const keys = Object.keys(node);
      for (let i = keys.length - 1; i >= 0; i -= 1) {
        stack.push(node[keys[i]]);
      }
    }
  }

  return items;
}

async function fetchYouTubeVideosList({ category = 'movies', query = '' }) {
  const catKey = YOUTUBE_CATEGORY_CONFIG[category] ? category : 'movies';
  const cleanQuery = typeof query === 'string' ? query.trim().slice(0, 100) : '';
  const cacheKey = `${catKey}:${cleanQuery.toLowerCase()}`;
  const cached = youtubeCache.get(cacheKey);
  if (cached && Date.now() - cached.ts < YOUTUBE_CACHE_TTL_MS) {
    return cached.items;
  }

  const apiKey = process.env.YOUTUBE_API_KEY;
  let items = [];

  if (apiKey) {
    try {
      if (cleanQuery) {
        const searchUrl = new URL('https://www.googleapis.com/youtube/v3/search');
        searchUrl.searchParams.set('part', 'snippet');
        searchUrl.searchParams.set('type', 'video');
        searchUrl.searchParams.set('maxResults', '18');
        searchUrl.searchParams.set('q', cleanQuery);
        searchUrl.searchParams.set('key', apiKey);
        const sRes = await fetch(searchUrl.toString());
        const sJson = await sRes.json();
        const ids = (sJson.items || [])
          .map((it) => it.id?.videoId)
          .filter(Boolean);
        if (ids.length > 0) {
          const detUrl = new URL('https://www.googleapis.com/youtube/v3/videos');
          detUrl.searchParams.set('part', 'snippet,contentDetails,statistics');
          detUrl.searchParams.set('id', ids.join(','));
          detUrl.searchParams.set('key', apiKey);
          const dRes = await fetch(detUrl.toString());
          const dJson = await dRes.json();
          items = (dJson.items || []).map((v) => ({
            id: v.id,
            title: v.snippet?.title || 'YouTube Video',
            channel: v.snippet?.channelTitle || 'YouTube',
            views: formatCompactViews(v.statistics?.viewCount),
            publishedAt: v.snippet?.publishedAt || '',
            duration: formatIsoDuration(v.contentDetails?.duration),
            thumbnail:
              v.snippet?.thumbnails?.high?.url ||
              `https://i.ytimg.com/vi/${v.id}/hqdefault.jpg`,
          }));
        }
      } else {
        const popUrl = new URL('https://www.googleapis.com/youtube/v3/videos');
        popUrl.searchParams.set('part', 'snippet,contentDetails,statistics');
        popUrl.searchParams.set('chart', 'mostPopular');
        popUrl.searchParams.set('regionCode', 'US');
        popUrl.searchParams.set('maxResults', '18');
        popUrl.searchParams.set(
          'videoCategoryId',
          YOUTUBE_CATEGORY_CONFIG[catKey].categoryId
        );
        popUrl.searchParams.set('key', apiKey);
        const pRes = await fetch(popUrl.toString());
        const pJson = await pRes.json();
        items = (pJson.items || []).map((v) => ({
          id: v.id,
          title: v.snippet?.title || 'YouTube Video',
          channel: v.snippet?.channelTitle || 'YouTube',
          views: formatCompactViews(v.statistics?.viewCount),
          publishedAt: v.snippet?.publishedAt || '',
          duration: formatIsoDuration(v.contentDetails?.duration),
          thumbnail:
            v.snippet?.thumbnails?.high?.url ||
            `https://i.ytimg.com/vi/${v.id}/hqdefault.jpg`,
        }));
      }
    } catch (apiErr) {
      console.warn('YouTube Data API fallback triggered:', apiErr.message);
    }
  }

  if (items.length === 0) {
    const effectiveSearch =
      cleanQuery || YOUTUBE_CATEGORY_CONFIG[catKey].searchQuery;
    const ytUrl = `https://www.youtube.com/results?search_query=${encodeURIComponent(
      effectiveSearch
    )}&hl=en&gl=US`;
    const pageRes = await fetch(ytUrl, {
      headers: {
        'User-Agent':
          'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
        'Accept-Language': 'en-US,en;q=0.9',
      },
    });
    const html = await pageRes.text();
    const match = html.match(/var ytInitialData = (\{.+?\});<\/script>/);
    if (match && match[1]) {
      const parsed = JSON.parse(match[1]);
      items = extractVideosFromYtInitialData(parsed, 18);
    }
  }

  if (items.length > 0) {
    if (youtubeCache.size >= 80) {
      const oldestKey = youtubeCache.keys().next().value;
      youtubeCache.delete(oldestKey);
    }
    youtubeCache.set(cacheKey, { ts: Date.now(), items });
  }

  return items;
}

app.get('/api/youtube/videos', async (req, res) => {
  const clientIp = getHttpClientIp(req);
  if (isRateLimited(youtubeQueryBuckets, clientIp, 45, 60000)) {
    return res.status(429).json({
      ok: false,
      error: 'Too many YouTube requests. Please wait a moment.',
    });
  }

  const category =
    typeof req.query.category === 'string' ? req.query.category.toLowerCase() : 'movies';
  const query = typeof req.query.q === 'string' ? req.query.q : '';

  try {
    const items = await fetchYouTubeVideosList({ category, query });
    return res.json({ ok: true, items });
  } catch (err) {
    console.warn('YouTube browse error:', err.message);
    return res.json({ ok: true, items: [] });
  }
});

io.on('connection', (socket) => {
  const clientIp = getClientIp(socket);

  socket.on('create-room', (arg1, arg2) => {
    const callback = typeof arg1 === 'function' ? arg1 : arg2;
    const payload = typeof arg1 === 'object' && arg1 !== null ? arg1 : {};

    if (isRateLimited(createRoomAttempts, clientIp, 12, 60000)) {
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Too many room creation requests. Please wait a minute.' });
      }
      return;
    }

    const displayName = sanitizeLabel(payload.displayName, 'Host', 24);
    const roomName = sanitizeLabel(payload.roomName, '', 40);
    const isPublic = Boolean(payload.isPublic);

    removeSocketFromRoom(socket, { immediate: true });

    const roomCode = generateUniqueRoomCode();
    if (!roomCode) {
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Server room capacity reached. Try again later.' });
      }
      return;
    }

    const hostSecret = issueHostSecret(roomCode);

    const room = {
      hostId: socket.id,
      hostName: displayName,
      roomName,
      isPublic,
      hostSecret,
      isLocked: false,
      closeTimer: null,
      viewers: new Set(),
      hasVideo: false,
      videoName: '',
      sourceType: 'local',
      sourceId: '',
      messages: [
        createSystemMessage(
          roomName
            ? `${roomName} (${roomCode}) created. Watch together in sync.`
            : `Room ${roomCode} created. Share the code privately to watch together.`
        ),
      ],
      playbackState: {
        isPlaying: false,
        currentTime: 0,
        duration: 0,
        playbackRate: 1,
        updatedAt: Date.now(),
      },
    };

    rooms.set(roomCode, room);
    socketRoomMap.set(socket.id, { roomCode, role: 'host', displayName });
    socket.join(roomCode);

    if (isPublic) {
      io.emit('public-rooms-updated', getPublicRoomsList());
    }

    if (typeof callback === 'function') {
      callback({
        ok: true,
        hostSecret,
        messages: room.messages,
        ...getRoomSummary(roomCode, room),
      });
    }
  });

  socket.on('list-public-rooms', (callback) => {
    if (typeof callback === 'function') {
      callback({ ok: true, rooms: getPublicRoomsList() });
    }
  });

  socket.on('update-room-settings', ({ roomName, isPublic } = {}, callback) => {
    const membership = socketRoomMap.get(socket.id);
    if (!membership || membership.role !== 'host') {
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Only host can update room settings.' });
      }
      return;
    }

    const room = rooms.get(membership.roomCode);
    if (!room) {
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Room not found.' });
      }
      return;
    }

    const wasPublic = Boolean(room.isPublic);
    if (typeof roomName === 'string') {
      room.roomName = sanitizeLabel(roomName, '', 40);
    }
    if (typeof isPublic === 'boolean') {
      room.isPublic = isPublic;
    }

    io.to(membership.roomCode).emit(
      'room-updated',
      getRoomSummary(membership.roomCode, room)
    );
    if (wasPublic || room.isPublic) {
      io.emit('public-rooms-updated', getPublicRoomsList());
    }

    if (typeof callback === 'function') {
      callback({ ok: true, ...getRoomSummary(membership.roomCode, room) });
    }
  });

  socket.on('rejoin-host', ({ roomCode, hostSecret, displayName, preserveVideo, videoName } = {}, callback) => {
    const normalizedCode = typeof roomCode === 'string' ? roomCode.trim() : '';
    if (!/^\d{4}$/.test(normalizedCode) || !verifyHostSecret(normalizedCode, hostSecret)) {
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Room session expired.' });
      }
      return;
    }

    const hostName = sanitizeLabel(displayName, 'Host', 24);
    const safeVideoName = sanitizeLabel(videoName, '', 140);

    let room = rooms.get(normalizedCode);

    // Only restore if the HMAC-signed hostSecret was genuinely issued by this server
    if (!room) {
      room = {
        hostId: socket.id,
        hostName,
        hostSecret,
        isLocked: false,
        closeTimer: null,
        viewers: new Set(),
        hasVideo: Boolean(preserveVideo),
        videoName: preserveVideo ? safeVideoName : '',
        messages: [createSystemMessage(`Room ${normalizedCode} restored.`)],
        playbackState: {
          isPlaying: false,
          currentTime: 0,
          duration: 0,
          playbackRate: 1,
          updatedAt: Date.now(),
        },
      };
      rooms.set(normalizedCode, room);
    } else if (room.hostSecret !== hostSecret) {
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Room session expired.' });
      }
      return;
    }

    if (room.closeTimer) {
      clearTimeout(room.closeTimer);
      room.closeTimer = null;
    }

    room.hostId = socket.id;
    room.hostName = hostName;
    if (!preserveVideo) {
      room.hasVideo = false;
      room.videoName = '';
      room.sourceType = 'local';
      room.sourceId = '';
      room.playbackState = {
        isPlaying: false,
        currentTime: 0,
        duration: 0,
        playbackRate: 1,
        updatedAt: Date.now(),
      };
    } else if (safeVideoName) {
      room.hasVideo = true;
      room.videoName = safeVideoName;
    }

    socketRoomMap.set(socket.id, {
      roomCode: normalizedCode,
      role: 'host',
      displayName: hostName,
    });
    socket.join(normalizedCode);

    io.to(normalizedCode).emit('room-updated', getRoomSummary(normalizedCode, room));
    pushRoomMessage(
      normalizedCode,
      room,
      createSystemMessage(
        preserveVideo
          ? 'Host connection restored.'
          : 'Host reconnected. Select a video to resume.'
      )
    );

    if (typeof callback === 'function') {
      callback({
        ok: true,
        viewerIds: Array.from(room.viewers),
        messages: room.messages,
        ...getRoomSummary(normalizedCode, room),
      });
    }
  });

  socket.on('join-room', ({ roomCode, displayName } = {}, callback) => {
    if (checkRateLimitOnly(failedJoinAttempts, clientIp, 5)) {
      if (typeof callback === 'function') {
        callback({
          ok: false,
          error: 'Too many invalid room attempts. Please wait 60 seconds.',
        });
      }
      return;
    }

    const normalizedCode = typeof roomCode === 'string' ? roomCode.trim() : '';

    if (!/^\d{4}$/.test(normalizedCode)) {
      recordFailure(failedJoinAttempts, clientIp, 60000);
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Please enter a valid 4-digit room code.' });
      }
      return;
    }

    const room = rooms.get(normalizedCode);
    if (!room) {
      recordFailure(failedJoinAttempts, clientIp, 60000);
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Room not found. Check the 4-digit code and try again.' });
      }
      return;
    }

    if (room.isLocked) {
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'This room is locked by the host.' });
      }
      return;
    }

    failedJoinAttempts.delete(clientIp);
    removeSocketFromRoom(socket);

    const viewerName = sanitizeLabel(
      displayName,
      `Viewer ${room.viewers.size + 1}`,
      24
    );

    room.viewers.add(socket.id);
    socketRoomMap.set(socket.id, {
      roomCode: normalizedCode,
      role: 'viewer',
      displayName: viewerName,
    });
    socket.join(normalizedCode);

    // Notify host so it creates an RTCPeerConnection offer for this viewer
    io.to(room.hostId).emit('viewer-joined', {
      viewerId: socket.id,
      viewerCount: room.viewers.size,
    });

    io.to(normalizedCode).emit('room-updated', getRoomSummary(normalizedCode, room));
    pushRoomMessage(
      normalizedCode,
      room,
      createSystemMessage(`${viewerName} joined the room.`)
    );

    if (typeof callback === 'function') {
      callback({
        ok: true,
        hostId: room.hostId,
        displayName: viewerName,
        messages: room.messages,
        ...getRoomSummary(normalizedCode, room),
      });
    }
  });

  socket.on('toggle-room-lock', ({ locked } = {}) => {
    const membership = socketRoomMap.get(socket.id);
    if (!membership || membership.role !== 'host') return;

    const room = rooms.get(membership.roomCode);
    if (!room || room.hostId !== socket.id) return;

    room.isLocked = typeof locked === 'boolean' ? locked : !room.isLocked;
    io.to(membership.roomCode).emit('room-updated', getRoomSummary(membership.roomCode, room));
    pushRoomMessage(
      membership.roomCode,
      room,
      createSystemMessage(
        room.isLocked
          ? 'Room locked by host. No new joiners allowed.'
          : 'Room unlocked by host.'
      )
    );
  });

  socket.on('kick-viewer', ({ viewerId } = {}) => {
    const membership = socketRoomMap.get(socket.id);
    if (!membership || membership.role !== 'host' || !viewerId) return;

    const room = rooms.get(membership.roomCode);
    if (!room || room.hostId !== socket.id || !room.viewers.has(viewerId)) return;

    const targetMembership = socketRoomMap.get(viewerId);
    const targetName = targetMembership?.displayName || 'Viewer';
    room.viewers.delete(viewerId);
    socketRoomMap.delete(viewerId);

    const targetSocket = io.sockets.sockets.get(viewerId);
    if (targetSocket) {
      targetSocket.leave(membership.roomCode);
      targetSocket.emit('room-closed', {
        message: 'You were removed from the watch party by the host.',
      });
    }

    io.to(room.hostId).emit('viewer-left', {
      viewerId,
      viewerCount: room.viewers.size,
    });
    io.to(membership.roomCode).emit('room-updated', getRoomSummary(membership.roomCode, room));
    pushRoomMessage(
      membership.roomCode,
      room,
      createSystemMessage(`${targetName} was removed by the host.`)
    );
  });

  socket.on('send-chat', ({ text } = {}, callback) => {
    const membership = socketRoomMap.get(socket.id);
    if (!membership) return;

    if (isRateLimited(chatRateBuckets, socket.id, 25, 10000)) {
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Slow down—sending too many messages.' });
      }
      return;
    }

    const room = rooms.get(membership.roomCode);
    if (!room) return;

    const cleaned = sanitizeLabel(text, '', 500);
    if (!cleaned) {
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Message cannot be empty.' });
      }
      return;
    }

    const message = {
      id: `${Date.now()}-${crypto.randomBytes(4).toString('hex')}`,
      senderId: socket.id,
      senderName: membership.displayName || (membership.role === 'host' ? 'Host' : 'Viewer'),
      role: membership.role,
      text: cleaned,
      type: 'user',
      timestamp: Date.now(),
    };

    pushRoomMessage(membership.roomCode, room, message);
    if (typeof callback === 'function') {
      callback({ ok: true, message });
    }
  });

  socket.on('send-reaction', ({ emoji } = {}) => {
    const membership = socketRoomMap.get(socket.id);
    if (!membership) return;

    const allowed = new Set(['🔥', '😂', '❤️', '👏', '😮', '🍿', '👍']);
    if (typeof emoji !== 'string' || !allowed.has(emoji)) return;
    if (isRateLimited(chatRateBuckets, socket.id, 30, 10000)) return;

    io.to(membership.roomCode).emit('reaction-burst', {
      emoji,
      senderId: socket.id,
      senderName: membership.displayName || 'Guest',
    });
  });

  socket.on('host-video-ready', ({ videoName, sourceType = 'local', sourceId = '' } = {}) => {
    const membership = socketRoomMap.get(socket.id);
    if (!membership || membership.role !== 'host') return;

    const room = rooms.get(membership.roomCode);
    if (!room) return;

    const allowedSource =
      sourceType === 'youtube' || sourceType === 'drive' ? sourceType : 'local';
    const cleanedSourceId =
      typeof sourceId === 'string' ? sourceId.trim() : '';

    if (allowedSource !== 'local' && !/^[a-zA-Z0-9_-]{6,80}$/.test(cleanedSourceId)) {
      return;
    }

    const nextSourceId = allowedSource === 'local' ? '' : cleanedSourceId;
    // The host re-emits this event with the real YouTube title once the player
    // reports it. Same source means it is a metadata refresh, not a new video:
    // keep the existing playback state so viewers are not reset to 00:00.
    const isSameSource =
      room.hasVideo &&
      room.sourceType === allowedSource &&
      room.sourceId === nextSourceId;

    room.hasVideo = true;
    room.sourceType = allowedSource;
    room.sourceId = nextSourceId;
    room.videoName = sanitizeLabel(
      videoName,
      allowedSource === 'youtube'
        ? 'YouTube Video'
        : allowedSource === 'drive'
        ? 'Google Drive Video'
        : 'Local Video',
      120
    );
    if (!isSameSource) {
      room.playbackState = {
        isPlaying: false,
        currentTime: 0,
        duration: 0,
        playbackRate: 1,
        updatedAt: Date.now(),
      };
    }

    io.to(membership.roomCode).emit('room-updated', getRoomSummary(membership.roomCode, room));
  });

  socket.on('host-video-error', ({ message } = {}) => {
    const membership = socketRoomMap.get(socket.id);
    if (!membership || membership.role !== 'host') return;

    const room = rooms.get(membership.roomCode);
    if (!room) return;

    room.hasVideo = false;
    io.to(membership.roomCode).emit('room-updated', getRoomSummary(membership.roomCode, room));
    socket.to(membership.roomCode).emit('host-video-error', {
      message:
        typeof message === 'string' && message
          ? message
          : 'Host video format is not supported by the browser.',
    });
  });

  socket.on('sync-playback', ({ action, currentTime, duration, isPlaying, playbackRate } = {}) => {
    const membership = socketRoomMap.get(socket.id);
    if (!membership || membership.role !== 'host') return;

    const room = rooms.get(membership.roomCode);
    if (!room) return;

    room.playbackState = {
      isPlaying: Boolean(isPlaying),
      currentTime: Number.isFinite(currentTime) ? currentTime : 0,
      duration:
        Number.isFinite(duration) && duration > 0
          ? duration
          : room.playbackState?.duration || 0,
      playbackRate: Number.isFinite(playbackRate) ? playbackRate : 1,
      updatedAt: Date.now(),
    };

    socket.to(membership.roomCode).emit('sync-playback', {
      action: action || 'sync',
      ...room.playbackState,
    });
  });

  socket.on('request-stream', () => {
    const membership = socketRoomMap.get(socket.id);
    if (!membership || membership.role !== 'viewer') return;

    const room = rooms.get(membership.roomCode);
    if (!room) return;

    io.to(room.hostId).emit('viewer-joined', {
      viewerId: socket.id,
      viewerCount: room.viewers.size,
    });
  });

  socket.on('webrtc-offer', ({ targetId, sdp, epoch } = {}) => {
    if (!targetId || !sdp) return;
    const sender = socketRoomMap.get(socket.id);
    const target = socketRoomMap.get(targetId);
    if (
      !sender ||
      !target ||
      sender.roomCode !== target.roomCode ||
      sender.role !== 'host' ||
      target.role !== 'viewer'
    ) {
      return;
    }
    io.to(targetId).emit('webrtc-offer', {
      senderId: socket.id,
      sdp,
      epoch,
    });
  });

  socket.on('webrtc-answer', ({ targetId, sdp, epoch } = {}) => {
    if (!targetId || !sdp) return;
    const sender = socketRoomMap.get(socket.id);
    const target = socketRoomMap.get(targetId);
    if (
      !sender ||
      !target ||
      sender.roomCode !== target.roomCode ||
      sender.role !== 'viewer' ||
      target.role !== 'host'
    ) {
      return;
    }
    io.to(targetId).emit('webrtc-answer', {
      senderId: socket.id,
      sdp,
      epoch,
    });
  });

  socket.on('webrtc-ice-candidate', ({ targetId, candidate, epoch } = {}) => {
    if (!targetId || !candidate) return;
    const sender = socketRoomMap.get(socket.id);
    const target = socketRoomMap.get(targetId);
    if (!sender || !target || sender.roomCode !== target.roomCode) {
      return;
    }
    io.to(targetId).emit('webrtc-ice-candidate', {
      senderId: socket.id,
      candidate,
      epoch,
    });
  });

  socket.on('leave-room', () => {
    chatRateBuckets.delete(socket.id);
    removeSocketFromRoom(socket, { immediate: true });
  });

  socket.on('disconnect', () => {
    chatRateBuckets.delete(socket.id);
    removeSocketFromRoom(socket, { immediate: false });
  });
});

server.listen(PORT, () => {
  console.log(`Watch Together signaling server running on http://localhost:${PORT}`);
});
