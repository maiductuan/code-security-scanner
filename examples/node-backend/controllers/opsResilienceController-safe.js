const axios = require('axios');
const { Pool } = require('pg');
const { PrismaClient } = require('@prisma/client');

const sharedPrisma = new PrismaClient();
const sharedDbPool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 20,
  connectionTimeoutMillis: 5000,
});

// 1. Bounded chunked processing
exports.processBatchSafe = async (items, saveOrder) => {
  const results = [];
  for (let i = 0; i < items.length; i += 10) {
    const chunk = items.slice(i, i + 10);
    results.push(...await Promise.all(chunk.map((item) => saveOrder(item))));
  }
  return results;
};


// 2. Linear-time regex
exports.validateSlugSafe = (slug) => {
  const slugRe = /^[a-z0-9._-]+$/i;
  return slugRe.test(slug);
};


// 3. Axios client instance with explicit timeout
exports.createPartnerClientSafe = () => {
  return axios.create({ baseURL: 'https://api.partner.com', timeout: 5000 });
};


// 4. Timer properly cleaned up
exports.startMetricsPollerSafe = (req, res) => {
  const timer = setInterval(() => refreshMetrics(), 10000);
  res.on('close', () => clearInterval(timer));
  res.json({ started: true });
};


// 5. Reuses module-level singleton Prisma client
exports.getMetricSafe = async (req, res) => {
  const metric = await sharedPrisma.metric.findFirst();
  res.json(metric);
};


// 6. Module-level singleton DB pool configured with bounded max size and timeout
exports.getDbPoolSafe = () => sharedDbPool;
