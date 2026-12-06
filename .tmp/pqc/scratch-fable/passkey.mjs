import { createRequire } from "node:module";
const require = createRequire("/home/ubuntu/.t3/worktrees/zentity/8c652888-e55e792b1419d68d/apps/web/package.json");
const { generateRegistrationOptions } = await import(require.resolve("@simplewebauthn/server"));
const o = await generateRegistrationOptions({ rpName: "x", rpID: "localhost", userName: "u" });
console.log(JSON.stringify(o.pubKeyCredParams));
