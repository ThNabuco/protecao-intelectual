import { createApp } from "./app.js";

const app = createApp();
const { port, env, listenHost } = app.locals.config;
app.listen(port, listenHost, () => {
  console.log(`Proteção Intelectual em http://${listenHost}:${port} (${env})`);
});

setInterval(() => {
  app.locals.retryPending().catch((error) => {
    console.error("falha ao reprocessar pendências", error.message);
  });
}, 8000);
