import { createRequire } from "node:module";
const require = createRequire("/home/ubuntu/.t3/worktrees/zentity/8c652888-e55e792b1419d68d/apps/web/package.json");
const jose = await import(require.resolve("jose"));
const out = {};
out.node = process.version;
// ML-DSA JWT via jose
for (const alg of ["ML-DSA-44","ML-DSA-65","ML-DSA-87","EdDSA","RS256","ES256"]) {
  try {
    const { publicKey, privateKey } = await jose.generateKeyPair(alg, { extractable: true });
    const jwk = await jose.exportJWK(publicKey);
    const t0 = performance.now();
    let jwt;
    for (let i=0;i<50;i++) jwt = await new jose.SignJWT({ sub: "u", scope: "openid", iss:"https://x", aud:"c", cnf:{jkt:"x".repeat(43)} }).setProtectedHeader({ alg, kid: "k" }).setExpirationTime("5m").sign(privateKey);
    const t1 = performance.now();
    for (let i=0;i<50;i++) await jose.jwtVerify(jwt, publicKey);
    const t2 = performance.now();
    out[alg] = { kty: jwk.kty, jwkBytes: JSON.stringify(jwk).length, jwtBytes: jwt.length, signMs: ((t1-t0)/50).toFixed(2), verifyMs: ((t2-t1)/50).toFixed(2) };
  } catch (e) { out[alg] = "ERR " + e.message; }
}
// mixed JWKS: RS256 token verified against local set containing AKP key
try {
  const rs = await jose.generateKeyPair("RS256", { extractable: true });
  const ml = await jose.generateKeyPair("ML-DSA-65", { extractable: true });
  const set = jose.createLocalJWKSet({ keys: [ { ...(await jose.exportJWK(ml.publicKey)), kid: "pq", alg: "ML-DSA-65", use:"sig" }, { ...(await jose.exportJWK(rs.publicKey)), kid: "rsa", alg: "RS256", use:"sig" } ] });
  const jwt = await new jose.SignJWT({}).setProtectedHeader({ alg: "RS256", kid: "rsa" }).sign(rs.privateKey);
  await jose.jwtVerify(jwt, set); out.mixedJwksKid = "ok";
  const jwt2 = await new jose.SignJWT({}).setProtectedHeader({ alg: "RS256" }).sign(rs.privateKey);
  try { await jose.jwtVerify(jwt2, set); out.mixedJwksNoKid = "ok"; } catch (e) { out.mixedJwksNoKid = "ERR " + e.code; }
} catch (e) { out.mixed = "ERR " + e.message; }
// WebCrypto KEMs
const s = crypto.subtle;
for (const name of ["ML-KEM-768","ML-KEM-1024","MLKEM768-X25519","X-Wing","MLKEM768X25519","MLKEM1024-P384","SLH-DSA-SHA2-128s","ChaCha20-Poly1305"]) {
  try { const supported = typeof SubtleCrypto.supports === "function" ? SubtleCrypto.supports("generateKey", name) : "n/a"; 
    let gen = "?"; try { await s.generateKey({ name }, true, name.includes("KEM")||name==="X-Wing" ? ["encapsulateBits","decapsulateBits"] : name.startsWith("SLH")?["sign","verify"]:["encrypt","decrypt"]); gen="ok"; } catch(e){ gen = "ERR "+e.name; }
    out["wc:"+name] = { supported, gen }; } catch (e) { out["wc:"+name] = "ERR " + e.message; }
}
// jose JWE with ML-KEM?
for (const alg of ["ML-KEM-768","ML-KEM-768+A256KW","HPKE-0","HPKE-7","ECDH-ES"]) {
  try { await jose.generateKeyPair(alg); out["jwe:"+alg]="ok"; } catch(e){ out["jwe:"+alg]="ERR "+(e.code||e.name); }
}
out.joseVersion = require("jose/package.json").version;
console.log(JSON.stringify(out,null,1));
