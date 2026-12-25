import subprocess,sys,hashlib
rows=subprocess.check_output([sys.argv[1],"--hash-fixtures"],text=True,timeout=30).splitlines()
assert len(rows)==264
patterns=[b'a'*1000000,bytes((i*37+i//13)%256 for i in range(1000000))]
for row in rows:
    p,n,h=row.split()
    assert hashlib.sha256(patterns[int(p)][:int(n)]).hexdigest()==h
print("SHA256_ORACLE_PASS fixtures=264")
