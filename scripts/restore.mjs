import { loadConfig } from "../src/config.js";
import { restoreBackup } from "../src/backup.js";

const backupPath = process.argv[2];
if (!backupPath) {
  console.error("Informe a pasta da cópia de segurança.");
  process.exit(1);
}
const config = loadConfig();
const result = restoreBackup(config, backupPath);
console.log(JSON.stringify(result));
