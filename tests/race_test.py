import os, subprocess, sys, tempfile, threading, time
for BIN in sys.argv[1:]:
    for trial in range(3):
        d = tempfile.mkdtemp(prefix="shred-race-")
        with open(d+"/f","wb") as fh: fh.write(b"A"*30_000_000)
        with open(d+"/victim","wb") as fh: fh.write(b"VICTIM")
        p = subprocess.Popen([BIN,"-n","3","-u","f"], cwd=d, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(0.05)
        # attacker swaps target name with victim
        try: os.rename(d+"/victim", d+"/f")
        except FileNotFoundError: pass
        out, err = p.communicate(timeout=60)
        victim_alive = os.path.exists(d+"/f") and open(d+"/f","rb").read() == b"VICTIM"
        print(os.path.basename(BIN), trial, "exit", p.returncode, "victim-alive", victim_alive, "files", os.listdir(d))
