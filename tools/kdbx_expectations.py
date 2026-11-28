import base64, sys, shutil, os
from pykeepass import PyKeePass
OUT='/home/claude/phspm/core-database/src/test/resources/kdbx/'
cases=[('test3.kdbx','test3.key'),('test4.kdbx','test4.key'),('test4_aes.kdbx','test4.key'),('test4_aeskdf.kdbx','test4.key'),
       ('test4_argon2id.kdbx',None),('test4_chacha20.kdbx','test4.key'),('test4_hex.kdbx','test4_hex.key'),('test4_keyx.kdbx','test4_keyx.keyx')]
b=lambda s: base64.b64encode((s or '').encode()).decode()
idx=[]
for f,k in cases:
    kp=PyKeePass(f,'password',k)
    rb=kp.recyclebin_group
    def in_bin(e):
        g=e.group
        while g is not None:
            if rb is not None and g.uuid==rb.uuid: return True
            g=g.parentgroup
        return False
    lines=[]
    skipped=0
    for e in kp.entries:
        if in_bin(e): skipped+=1; continue
        path='/'.join(x for x in (e.group.path or []) if x)
        props=dict(e.custom_properties)
        if e.otp: props['otp']=e.otp   # pykeepass exposes this string separately; it is an ordinary KeePass string
        strings='\n'.join(sorted(f'{kk}={vv or ""}' for kk,vv in props.items()))
        atts=','.join(sorted(f'{a.filename}:{len(a.data)}' for a in e.attachments))
        lines.append('\t'.join([b(path),b(e.title),b(e.username),b(e.password),b(e.url),b(e.notes),b(';'.join(e.tags or [])),b(strings),str(len(e.history)),b(atts),'1' if e.expires else '0']))
    shutil.copy(f,OUT+f)
    if k: shutil.copy(k,OUT+k)
    open(OUT+f+'.expected','w').write('\n'.join(sorted(lines))+'\n')
    idx.append(f"{f}\t{k or ''}\t{kp.version[0]}.{kp.version[1]}\t{len(lines)}\t{skipped}\t{len(kp.groups)}")
    print(idx[-1])
shutil.copy('test4_twofish.kdbx',OUT+'test4_twofish.kdbx')
open(OUT+'index.tsv','w').write('\n'.join(idx)+'\n')
