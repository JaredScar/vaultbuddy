#!/usr/bin/env node
// Minimal stand-in for the Bitwarden CLI, used only by tests.
import { writeFileSync, readFileSync, existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const args = process.argv.slice(2);
const appdata = process.env.BITWARDENCLI_APPDATA_DIR;
const statePath = appdata ? join(appdata, "mock-state.json") : "";
const state = statePath && existsSync(statePath) ? JSON.parse(readFileSync(statePath, "utf8")) : {};
const save = () => { if (statePath) writeFileSync(statePath, JSON.stringify(state)); };
const opt = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
const die = (m) => { process.stderr.write(m + "\n"); process.exit(1); };
const needSession = () => {
  if (args.includes("--session")) die("refusing session key on the command line");
  if (process.env.BW_SESSION !== "SESSION123") die("You are not logged in / vault is locked.");
};

const ITEMS = [
  { id: "item-1", name: "Email", organizationId: null, attachments: [] },
  { id: "item-2", name: "Bank", organizationId: null, attachments: [{ id: "att-1", fileName: "recovery codes.txt", size: "24" }] },
  { id: "item-3", name: "Router", organizationId: "org-1", attachments: [] },
];

switch (args[0]) {
  case "config": state.server = args[2]; save(); console.log("Saved setting `config`."); break;
  case "login":
    if (process.env.BW_CLIENTID !== "user.test-client" || process.env.BW_CLIENTSECRET !== "s3cret") die("client_id or client_secret is incorrect. Try again.");
    state.loggedIn = true; save(); console.log("You are logged in!"); break;
  case "unlock": {
    if (!state.loggedIn) die("You are not logged in.");
    const pw = process.env[opt("--passwordenv")];
    if (pw !== "correct horse battery staple") die("Invalid master password.");
    process.stdout.write("SESSION123"); break;
  }
  case "sync": needSession(); console.log("Syncing complete."); break;
  case "export": {
    if (args.includes("--help")) {
      process.stdout.write("  --format <format>\\n  --output <output>\\n  --password [password]\\n  --organizationid <organizationid>\\n");
      break;
    }
    needSession();
    if (opt("--format") !== "encrypted_json") die("format");
    let pw = process.env.VB_EXPORT_PASSWORD;
    const i = args.indexOf("--password");
    if (i >= 0 && args[i + 1] && !args[i + 1].startsWith("--")) pw = args[i + 1];
    if (!pw && process.env.VB_EXPORT_PW_FILE && existsSync(process.env.VB_EXPORT_PW_FILE)) pw = readFileSync(process.env.VB_EXPORT_PW_FILE, "utf8").trim();
    if (!pw) die("missing export password");
    const org = opt("--organizationid");
    const items = ITEMS.filter((it) => (org ? it.organizationId === org : !it.organizationId));
    const out = { encrypted: true, passwordProtected: true, salt: "c2FsdA==", kdfType: 0, kdfIterations: 600000, encKeyValidation_DO_NOT_EDIT: "2.xx|yy|zz", data: "2." + Buffer.from(JSON.stringify(items) + "|pw=" + pw).toString("base64") };
    writeFileSync(opt("--output"), JSON.stringify(out, null, 2));
    console.log("Saved " + opt("--output")); break;
  }
  case "list": needSession(); process.stdout.write(JSON.stringify(ITEMS)); break;
  case "get": {
    needSession();
    if (args[1] !== "attachment") die("unsupported");
    const outp = opt("--output");
    mkdirSync(join(outp, ".."), { recursive: true });
    writeFileSync(outp, "ABCD-EFGH-IJKL-MNOP-QRST\n");
    console.log("Saved " + outp); break;
  }
  case "import": {
    needSession();
    const envName = opt("--passwordenv");
    if (!envName || !process.env[envName]) die("import file password missing");
    const file = args.filter((a) => !a.startsWith("--"))[2];
    if (!file || !existsSync(file)) die("import file missing");
    console.log("Imported " + file); break;
  }
  case "create": {
    needSession();
    if (args[1] !== "attachment") die("unsupported create");
    const file = opt("--file");
    if (!file || !existsSync(file)) die("attachment file missing");
    console.log("Created attachment " + file); break;
  }
  case "lock": console.log("Your vault is locked."); break;
  case "logout": state.loggedIn = false; save(); console.log("You have logged out."); break;
  default: die("unknown command " + args[0]);
}
