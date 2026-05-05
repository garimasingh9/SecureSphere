const express = require('express');
const cors = require('cors');
const http = require('http');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);

// 1. Strict CORS Configuration (Crucial for fixing "Failed to fetch")
// In production, we restrict this to the exact frontend domain.
app.use(cors({
    origin: process.env.FRONTEND_URL || 'http://localhost:3000',
    methods: ["GET", "POST", "OPTIONS"],
    credentials: true
}));

app.use(express.json());

// 2. WebSocket setup with matching CORS
const io = new Server(server, {
  cors: {
    origin: process.env.FRONTEND_URL || 'http://localhost:3000',
    methods: ["GET", "POST"],
    credentials: true
  }
});

// Dummy DB
const alerts = [
    { id: 1, type: 'Port Scan', source_ip: '192.168.1.105', severity: 'High', timestamp: new Date() },
    { id: 2, type: 'Malware Signature', source_ip: '10.0.0.42', severity: 'Critical', timestamp: new Date() }
];

// 3. Proper API Route Definition
app.get('/api/alerts', (req, res) => {
    try {
        res.status(200).json(alerts);
    } catch (error) {
        console.error("Route Error:", error);
        res.status(500).json({ message: "Internal Server Error" });
    }
});

setInterval(() => {
    const threatTypes = ['DDoS Attempt', 'Brute Force SSH', 'SQL Injection'];
    const newAlert = {
        id: Date.now(),
        type: threatTypes[Math.floor(Math.random() * threatTypes.length)],
        source_ip: `192.168.1.${Math.floor(Math.random() * 255)}`,
        severity: Math.random() > 0.8 ? 'Critical' : 'High',
        timestamp: new Date()
    };
    
    alerts.unshift(newAlert);
    if (alerts.length > 200) alerts.pop(); 
    io.emit('new_alert', newAlert);
}, 6000);

io.on('connection', (socket) => {
    console.log('[*] SecureSphere UI connected to WebSockets');
});

const PORT = process.env.PORT || 5000;
server.listen(PORT, () => {
    console.log(`[*] Backend API running on http://localhost:${PORT}`);
});
