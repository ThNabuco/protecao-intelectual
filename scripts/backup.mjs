import { loadConfig } from "../src/config.js";
import { openDb } from "../src/db.js";
import { createBackup } from "../src/backup.js";

const config = loadConfig();
const db = openDb(config);
const dest = await createBackup(db, config);
db.close();
console.log(dest);
