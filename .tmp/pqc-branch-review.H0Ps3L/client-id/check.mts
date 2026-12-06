import {createServer} from 'node:https';
import {readFileSync as read} from 'node:fs';
import {once} from 'node:events';
import assert from 'node:assert/strict';
import {fetchInternalService} from '/home/ubuntu/.t3/worktrees/zentity/2c144fcb-ecde0baceccb22fd/apps/web/src/lib/http/internal-service.ts';
process.env.INTERNAL_TLS_CA_PEM = read('trusted.crt','utf8');
for (const [id,host,expected] of [['trusted','localhost','ok'],['trusted','127.0.0.1','ERR_TLS_CERT_ALTNAME_INVALID'],['unrelated','localhost','DEPTH_ZERO_SELF_SIGNED_CERT']]) {
  const server=createServer({cert:read(id+'.crt'),key:read(id+'.key'),ecdhCurve:'X25519MLKEM768',minVersion:'TLSv1.3'},(_req,res)=>res.end('ok'));
  server.listen(0,'127.0.0.1'); await once(server,'listening');
  try {
    let result;
    try { result=await (await fetchInternalService('https://'+host+':'+server.address().port)).text() }
    catch (e) { result=e.cause?.code }
    assert.equal(result,expected);console.log(id, host, result)
  } finally {server.closeAllConnections();await new Promise(r=>server.close(r))}
}
