const http = require('http');
const path = require('path');
const express = require('express');
const cors = require('cors');
const { Server } = require('socket.io');

const PORT = process.env.PORT || 5000;
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN || '*';
const HOST_RECONNECT_GRACE_MS = Number(process.env.HOST_RECONNECT_GRACE_MS || 300000);

const app = express();
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(cors({ origin: CLIENT_ORIGIN }));
app.use(express.json());

const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: CLIENT_ORIGIN,
    methods: ['GET', 'POST'],
  },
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

function generateUniqueRoomCode() {
  if (rooms.size >= 9000) {
    return null;
  }
  let code;
  do {
    code = Math.floor(1000 + Math.random() * 9000).toString();
  } while (rooms.has(code));
  return code;
}

function getRoomSummary(roomCode, room) {
  return {
    roomCode,
    viewerCount: room.viewers.size,
    hasVideo: room.hasVideo,
    videoName: room.videoName,
    playbackState: room.playbackState,
  };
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
  const roomList = [];
  let totalViewers = 0;

  for (const [code, room] of rooms.entries()) {
    totalViewers += room.viewers.size;
    roomList.push(getRoomSummary(code, room));
  }

  return {
    activeRooms: rooms.size,
    totalViewers,
    roomList,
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
    activeRooms: data.activeRooms,
    totalViewers: data.totalViewers,
    uptimeSeconds: data.uptimeSeconds,
    uptimeFormatted: data.uptimeFormatted,
    rooms: data.roomList,
    checkedAt: data.checkedAt,
  });
});

io.on('connection', (socket) => {
  console.log(`Socket connected: ${socket.id}`);

  socket.on('create-room', (arg1, arg2) => {
    const callback = typeof arg1 === 'function' ? arg1 : arg2;
    const payload = typeof arg1 === 'object' && arg1 !== null ? arg1 : {};
    const displayName =
      typeof payload.displayName === 'string' && payload.displayName.trim()
        ? payload.displayName.trim().slice(0, 24)
        : 'Host';

    removeSocketFromRoom(socket, { immediate: true });

    const roomCode = generateUniqueRoomCode();
    if (!roomCode) {
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Server room capacity reached. Try again later.' });
      }
      return;
    }

    const hostSecret =
      Math.random().toString(36).slice(2) + Date.now().toString(36);

    const room = {
      hostId: socket.id,
      hostSecret,
      closeTimer: null,
      viewers: new Set(),
      hasVideo: false,
      videoName: '',
      messages: [createSystemMessage(`Room ${roomCode} created. Share the code to watch together.`)],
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

    console.log(`Room ${roomCode} created by host ${socket.id}`);
    if (typeof callback === 'function') {
      callback({
        ok: true,
        hostSecret,
        messages: room.messages,
        ...getRoomSummary(roomCode, room),
      });
    }
  });

  socket.on('rejoin-host', ({ roomCode, hostSecret, displayName, preserveVideo, videoName } = {}, callback) => {
    const normalizedCode = typeof roomCode === 'string' ? roomCode.trim() : '';
    if (!/^\d{4}$/.test(normalizedCode) || !hostSecret) {
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Room session expired.' });
      }
      return;
    }

    const hostName =
      typeof displayName === 'string' && displayName.trim()
        ? displayName.trim().slice(0, 24)
        : 'Host';

    let room = rooms.get(normalizedCode);

    // If the room existed before a brief server restart or grace timeout, restore it cleanly
    if (!room) {
      room = {
        hostId: socket.id,
        hostSecret,
        closeTimer: null,
        viewers: new Set(),
        hasVideo: Boolean(preserveVideo),
        videoName: preserveVideo && typeof videoName === 'string' ? videoName : '',
        messages: [createSystemMessage(`Room ${normalizedCode} restored.`)],
        playbackState: {
          isPlaying: false,
          currentTime: 0,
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
    if (!preserveVideo) {
      room.hasVideo = false;
      room.videoName = '';
      room.playbackState = {
        isPlaying: false,
        currentTime: 0,
        playbackRate: 1,
        updatedAt: Date.now(),
      };
    } else if (typeof videoName === 'string' && videoName) {
      room.hasVideo = true;
      room.videoName = videoName;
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

    console.log(`Host ${socket.id} rejoined room ${normalizedCode}`);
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
    const normalizedCode = typeof roomCode === 'string' ? roomCode.trim() : '';

    if (!/^\d{4}$/.test(normalizedCode)) {
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Please enter a valid 4-digit room code.' });
      }
      return;
    }

    const room = rooms.get(normalizedCode);
    if (!room) {
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Room not found. Check the 4-digit code and try again.' });
      }
      return;
    }

    removeSocketFromRoom(socket);

    const viewerName =
      typeof displayName === 'string' && displayName.trim()
        ? displayName.trim().slice(0, 24)
        : `Viewer ${room.viewers.size + 1}`;

    room.viewers.add(socket.id);
    socketRoomMap.set(socket.id, {
      roomCode: normalizedCode,
      role: 'viewer',
      displayName: viewerName,
    });
    socket.join(normalizedCode);

    console.log(`Viewer ${socket.id} (${viewerName}) joined room ${normalizedCode}`);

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

  socket.on('send-chat', ({ text } = {}, callback) => {
    const membership = socketRoomMap.get(socket.id);
    if (!membership) return;

    const room = rooms.get(membership.roomCode);
    if (!room) return;

    const cleaned = typeof text === 'string' ? text.trim().slice(0, 500) : '';
    if (!cleaned) {
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'Message cannot be empty.' });
      }
      return;
    }

    const message = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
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

  socket.on('host-video-ready', ({ videoName } = {}) => {
    const membership = socketRoomMap.get(socket.id);
    if (!membership || membership.role !== 'host') return;

    const room = rooms.get(membership.roomCode);
    if (!room) return;

    room.hasVideo = true;
    room.videoName = typeof videoName === 'string' ? videoName : '';
    room.playbackState = {
      isPlaying: false,
      currentTime: 0,
      playbackRate: 1,
      updatedAt: Date.now(),
    };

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
    io.to(targetId).emit('webrtc-offer', {
      senderId: socket.id,
      sdp,
      epoch,
    });
  });

  socket.on('webrtc-answer', ({ targetId, sdp, epoch } = {}) => {
    if (!targetId || !sdp) return;
    io.to(targetId).emit('webrtc-answer', {
      senderId: socket.id,
      sdp,
      epoch,
    });
  });

  socket.on('webrtc-ice-candidate', ({ targetId, candidate, epoch } = {}) => {
    if (!targetId || !candidate) return;
    io.to(targetId).emit('webrtc-ice-candidate', {
      senderId: socket.id,
      candidate,
      epoch,
    });
  });

  socket.on('leave-room', () => {
    removeSocketFromRoom(socket, { immediate: true });
  });

  socket.on('disconnect', () => {
    removeSocketFromRoom(socket, { immediate: false });
    console.log(`Socket disconnected: ${socket.id}`);
  });
});

server.listen(PORT, () => {
  console.log(`Watch Together signaling server running on http://localhost:${PORT}`);
});
