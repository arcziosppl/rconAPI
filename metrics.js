const express = require('express');
const fs = require('fs');
const os = require('os');

const router = express.Router();

let prevCpu = readCpuTicks();

function readCpuTicks() {
  try {
    const stat = fs.readFileSync('/proc/stat', 'utf8');
    const line = stat.split('\n')[0]; // "cpu  user nice system idle iowait irq softirq steal"
    const parts = line.trim().split(/\s+/).slice(1).map(Number);
    const idle = parts[3] + (parts[4] || 0); // idle + iowait
    const total = parts.reduce((acc, val) => acc + val, 0);
    return { idle, total };
  } catch {
    return null;
  }
}

function getCpuPercent() {
  const curr = readCpuTicks();
  if (!curr || !prevCpu) return null;

  const totalDiff = curr.total - prevCpu.total;
  const idleDiff = curr.idle - prevCpu.idle;
  prevCpu = curr;

  if (totalDiff === 0) return 0;
  return Number((((totalDiff - idleDiff) / totalDiff) * 100).toFixed(1));
}

function getMemoryStats() {
  try {
    const meminfo = fs.readFileSync('/proc/meminfo', 'utf8');
    const getKb = (key) => {
      const match = meminfo.match(new RegExp(`^${key}:\\s+(\\d+)`, 'm'));
      return match ? Number(match[1]) : 0;
    };

    const totalKb = getKb('MemTotal');
    const availKb = getKb('MemAvailable') || getKb('MemFree');
    const usedKb = totalKb - availKb;

    const swapTotalKb = getKb('SwapTotal');
    const swapFreeKb = getKb('SwapFree');

    return {
      totalMb: Math.round(totalKb / 1024),
      usedMb: Math.round(usedKb / 1024),
      availableMb: Math.round(availKb / 1024),
      usedPercent: Number(((usedKb / totalKb) * 100).toFixed(1)),
      swapUsedMb: Math.round((swapTotalKb - swapFreeKb) / 1024),
      swapTotalMb: Math.round(swapTotalKb / 1024),
    };
  } catch {
    const total = os.totalmem();
    const free = os.freemem();
    return {
      totalMb: Math.round(total / 1048576),
      usedMb: Math.round((total - free) / 1048576),
      availableMb: Math.round(free / 1048576),
      usedPercent: Number((((total - free) / total) * 100).toFixed(1)),
    };
  }
}

function getDiskStats(mountPath = '/') {
  try {
    const stats = fs.statfsSync(mountPath);
    const totalBytes = stats.blocks * stats.bsize;
    const freeBytes = stats.bavail * stats.bsize;
    const usedBytes = totalBytes - freeBytes;

    return {
      totalGb: Number((totalBytes / 1073741824).toFixed(1)),
      usedGb: Number((usedBytes / 1073741824).toFixed(1)),
      freeGb: Number((freeBytes / 1073741824).toFixed(1)),
      usedPercent: Number(((usedBytes / totalBytes) * 100).toFixed(1)),
    };
  } catch {
    return null;
  }
}

function requireMetricsAuth(req, res, next) {
  const token = process.env.METRICS_TOKEN;
  if (!token) return res.status(500).json({ error: 'METRICS_TOKEN not configured' });

  const authHeader = req.headers.authorization || '';
  if (authHeader !== `Bearer ${token}`) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  next();
}

router.get('/metrics', requireMetricsAuth, (req, res) => {
  const procMem = process.memoryUsage();
  const [load1, load5, load15] = os.loadavg();

  res.json({
    timestamp: new Date().toISOString(),
    host: {
      hostname: os.hostname(),
      uptimeSec: Math.round(os.uptime()),
      cpuCores: os.cpus().length,
      cpuPercent: getCpuPercent(),
      loadAvg: {
        '1m': Number(load1.toFixed(2)),
        '5m': Number(load5.toFixed(2)),
        '15m': Number(load15.toFixed(2)),
      },
      memory: getMemoryStats(),
      disk: getDiskStats('/'),
    },
    nodeProcess: {
      pid: process.pid,
      uptimeSec: Math.round(process.uptime()),
      rssMb: Math.round(procMem.rss / 1048576),
      heapUsedMb: Math.round(procMem.heapUsed / 1048576),
      pm2Id: process.env.pm_id ?? null,
    },
  });
});

module.exports = router;
