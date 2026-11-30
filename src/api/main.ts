import { loadConfig } from '../config.js';
import { connectDatabase } from '../db/client.js';
import { createApp } from './app.js';

const config = loadConfig();
const { db, pool } = connectDatabase(
  config.databaseUrl,
  config.databaseQueryTimeoutMs,
);
const app = createApp(db, config.logLevel);
pool.on('error', () => {
  app.log.error(
    'An idle database connection failed; new requests will reconnect',
  );
});
app.addHook('onClose', async () => {
  await pool.end();
});
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => {
    void app.close();
  });
}
try {
  await app.listen({ host: config.host, port: config.port });
} catch (error) {
  app.log.error(error, 'API startup failed');
  await app.close();
  process.exitCode = 1;
}
