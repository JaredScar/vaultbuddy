const level = (process.env.VAULTBUDDY_LOG ?? "info").toLowerCase();
const quiet = level === "quiet";
const debugOn = level === "debug";

const ts = () => new Date().toISOString();

export const log = {
  info: (...a: unknown[]) => !quiet && console.log(ts(), "INFO ", ...a),
  warn: (...a: unknown[]) => console.warn(ts(), "WARN ", ...a),
  error: (...a: unknown[]) => console.error(ts(), "ERROR", ...a),
  debug: (...a: unknown[]) => debugOn && console.log(ts(), "DEBUG", ...a),
};
