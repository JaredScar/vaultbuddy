#!/usr/bin/env node
// Stand-in for `bws`. Prints decrypted secrets only to stdout, as the real CLI does.
const args = process.argv.slice(2);
const die = (m) => { process.stderr.write(m + "\n"); process.exit(1); };
if (args.includes("--access-token")) die("refusing token on argv");
if (process.env.BWS_ACCESS_TOKEN !== "bws-test-token") die("bad token");
if (args[0] === "config") process.exit(0);
if (args[0] === "project" && args[1] === "list") {
  process.stdout.write(JSON.stringify([{ id: "proj-1", name: "App" }]));
  process.exit(0);
}
if (args[0] === "secret" && args[1] === "list") {
  process.stdout.write(JSON.stringify([{ id: "sec-1", key: "DB", value: "s3cret-value", projectId: args[2] }]));
  process.exit(0);
}
die("unknown " + args.join(" "));
