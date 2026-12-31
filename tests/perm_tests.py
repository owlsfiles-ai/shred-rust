import os, subprocess, sys, tempfile, stat
for BIN in sys.argv[1:]:
    name = os.path.basename(BIN)
    def run_as_nobody(args, cwd):
        return subprocess.run(["setpriv","--reuid=nobody","--regid=nogroup","--clear-groups",BIN]+args,
                              cwd=cwd, capture_output=True, timeout=30)
    def setup(mode, data=b"A"*100):
        d = tempfile.mkdtemp(prefix="shred-perm-")
        os.chmod(d, 0o777)
        p = os.path.join(d,"f")
        open(p,"wb").write(data); os.chown(p, 65534, 65534); os.chmod(p, mode)
        return d,p
    # 000 without force fails, with force succeeds and restores 000
    d,p = setup(0o000)
    r = run_as_nobody(["-n","1","-z","-x","f"], d)
    print(name,"000-noforce",r.returncode)
    r = run_as_nobody(["-f","-n","1","-z","-x","f"], d)
    print(name,"000-force",r.returncode, oct(os.stat(p).st_mode & 0o777), open(p,'rb').read()[:3] if os.access(p,os.R_OK) else b'?', r.stderr.decode()[:120])
    # 444 force + remove
    d,p = setup(0o444)
    r = run_as_nobody(["-f","-n","1","-u","f"], d)
    print(name,"444-force-remove",r.returncode, os.path.exists(p), r.stderr.decode()[:120])
    # 222 write-only: plain shred ok, verify fails before shredding
    d,p = setup(0o222)
    r = run_as_nobody(["--verify-readback","-n","1","f"], d)
    print(name,"222-verify-fails-first",r.returncode, r.stderr.decode()[:160])
    r = run_as_nobody(["-n","1","-z","-x","f"], d)
    os.chmod(p,0o644)
    print(name,"222-plain",r.returncode, open(p,'rb').read()[:3])
    # other-owner 444: force must refuse world-writable
    d = tempfile.mkdtemp(prefix="shred-perm-"); os.chmod(d,0o777)
    p=os.path.join(d,"f"); open(p,"wb").write(b"A"*10); os.chmod(p,0o444)  # root-owned
    r = run_as_nobody(["-f","-n","1","f"], d)
    print(name,"other-owner-force",r.returncode, oct(os.stat(p).st_mode & 0o777), r.stderr.decode()[:160])
    # parent dir not writable + remove: shred happens, removal fails loudly, file remains
    d,p = setup(0o644); os.chown(d,65534,65534); os.chmod(d,0o555)
    r = run_as_nobody(["-n","1","-u","f"], d)
    print(name,"ro-parent-remove",r.returncode, os.path.exists(p), os.listdir(d), r.stderr.decode()[:200])
    os.chmod(d,0o777)
