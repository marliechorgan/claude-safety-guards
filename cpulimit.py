"""How often does the system let a process run past RLIMIT_CPU, and what does its clock say then?"""
import json, os, resource, signal, subprocess, sys, time
C = '''
import resource, time, json, sys
resource.setrlimit(resource.RLIMIT_CPU, (1, 2))
m, p = time.monotonic(), time.process_time()
end = time.process_time() + 5; jump = 0; last = p; n = 0
while True:
    now = time.process_time(); jump = max(jump, now - last); last = now; n += 1
    if now >= end: break
u = resource.getrusage(resource.RUSAGE_SELF)
print(json.dumps({"clock": round(time.monotonic() - m, 3), "process_time": round(now - p, 3), "rusage": round(u.ru_utime + u.ru_stime, 3), "biggest jump": round(jump, 3), "turns": n}))
'''
N, W = int(sys.argv[1]), int(sys.argv[2]); ends, odd, live = {}, [], []
def reap(q):
    out = q.communicate()[0]; ends[q.returncode] = ends.get(q.returncode, 0) + 1
    if q.returncode == 0: odd.append(out.decode().strip())
for i in range(N):
    live.append(subprocess.Popen([sys.executable, "-I", "-S", "-c", C], stdout=subprocess.PIPE))
    if len(live) >= W: reap(live.pop(0))
for q in live: reap(q)
print(sys.platform, "ends (-24 = stopped by the limit):", ends); print("ran past the limit:", len(odd)); print("\n".join(odd[:10]))
