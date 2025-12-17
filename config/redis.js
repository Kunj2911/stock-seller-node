// config/redis.js
const redis = require('redis');

const createRedisClient = () => {
  const client = redis.createClient({
    url: process.env.REDIS_URL, // now uses redis:// (no TLS)
  });

  client.on('error', (err) => {
    console.error('Redis Client Error:', err);
  });

  client.on('ready', () => {
    console.log('✅ Redis connected');
  });

  return client;
};

module.exports = createRedisClient;
