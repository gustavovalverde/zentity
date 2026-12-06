import os, ssl, threading, socket, subprocess
from uvicorn import Config
from fastapi import FastAPI
from pathlib import Path
assert os.environ['OPENSSL_CONF'] == '/audit/openssl.cnf'
ctx=Config(FastAPI(),ssl_keyfile='/audit/key.pem',ssl_certfile='/audit/cert.pem')
ctx.load()
with socket.socket() as sock:
    sock.bind(('127.0.0.1', 0))
    sock.listen()
    for group in ('X25519MLKEM768','X25519'):
        def accept():
            conn,_=sock.accept()
            with conn:
                try:
                    with ctx.ssl.wrap_socket(conn, server_side=True): pass
                except ssl.SSLError as e:
                    print('server:',e.reason)
        thread=threading.Thread(target=accept)
        thread.start()
        p=subprocess.run(['openssl','s_client','-connect','127.0.0.1:'+str(sock.getsockname()[1]),'-tls1_3','-groups',group,'-brief','-verify_hostname','localhost','-verify_return_error','-CAfile','/audit/cert.pem'], input='',text=True,capture_output=True,env={k:v for k,v in os.environ.items() if k != 'OPENSSL_CONF'})
        thread.join(4)
        print(group, [s for s in p.stderr.splitlines() if 'group:' in s or 'Verification:' in s or 'handshake failure' in s])
        if group == 'X25519MLKEM768':
            assert 'Negotiated TLS1.3 group: X25519MLKEM768' in p.stderr and 'Verification: OK' in p.stderr
        else:
            assert 'handshake failure' in p.stderr
