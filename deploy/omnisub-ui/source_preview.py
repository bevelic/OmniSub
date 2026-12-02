"""Source materialization, immutable name key, bounded private preview snapshots."""
import base64
from collections import Counter
import csv
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time
from urllib.parse import urlsplit, unquote, quote, parse_qsl, urlencode
import yaml
from rename_rules import RenameError, valid_name
from smart_names import allocate


def name_key():
    path=Path(os.environ.get('OMNISUB_NAME_KEY_FILE',str(Path(os.environ.get('OMNISUB_RULES_DB','/state/rules.sqlite3')).parent/'name-key')))
    def read_existing():
        fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0))
        with os.fdopen(fd,'rb') as f:
            info=os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise RenameError('节点身份密钥必须是仅所有者可读写的普通文件。')
            value=f.read(33)
        if len(value)!=32:raise RenameError('节点身份密钥须为32字节，不能重新生成已有密钥。')
        return value
    try:
        try:return read_existing()
        except FileNotFoundError:pass
        path.parent.mkdir(parents=True,exist_ok=True)
        # Exclusive creation publishes a full key atomically through a hard link.
        tmp=path.with_name(path.name+'.'+secrets.token_hex(12))
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        try:
            with os.fdopen(fd,'wb') as f:f.write(secrets.token_bytes(32));f.flush();os.fsync(f.fileno())
            try:os.link(tmp,path)
            except FileExistsError:pass
        finally:tmp.unlink(missing_ok=True)
        return read_existing()
    except OSError as e:raise RenameError('无法读取或持久化节点身份密钥。') from e


def decode(text):return base64.b64decode(text+'='*(-len(text)%4),altchars=b'-_',validate=True)
def encode(text):return base64.urlsafe_b64encode(text.encode()).decode().rstrip('=')

def unpack(parts):
    records=[];writers=[]
    for i,part in enumerate(parts):
        if part.startswith('data:'):
            doc=yaml.safe_load(decode(part.partition(',')[2]));nodes=doc['proxies']
            for node in nodes:
                records.append({'name':node['name'],'identity':{k:v for k,v in node.items() if k!='name'}})
                writers.append(('yaml',i,node,doc))
            continue
        p=urlsplit(part);name=unquote(p.fragment);identity=part.partition('#')[0];writable=bool(name);obj=None
        if p.scheme in {'v2rayn','v2rayng'}:
            writable=False
            try:
                obj=json.loads(decode(p.path.removeprefix('/')))
                value=obj.get('Remarks')
                name=value if isinstance(value,str) else unquote(p.fragment)
                writable=isinstance(value,str) and bool(value)
                identity={k:v for k,v in obj.items() if k!='Remarks'}
            except (ValueError,UnicodeError,AttributeError):name=unquote(p.fragment)
        elif p.scheme=='vmess':
            writable=False
            try:
                obj=json.loads(decode(p.netloc+p.path))
                value=obj.get('ps')
                name=value if isinstance(value,str) else unquote(p.fragment)
                writable=isinstance(value,str) and bool(value)
                identity={k:v for k,v in obj.items() if k!='ps'}
            except (ValueError,UnicodeError,AttributeError):name=unquote(p.fragment)
        elif p.scheme=='ssr':
            writable=False
            try:
                inner=decode(p.netloc+p.path).decode();head,_,q=inner.partition('/?');fields=parse_qsl(q,keep_blank_values=True)
                remarks=dict(fields).get('remarks');name=decode(remarks).decode() if remarks else '';writable=bool(name)
                obj=(head,fields);identity=[head,sorted((k,v) for k,v in fields if k!='remarks')]
            except (ValueError,UnicodeError):name=unquote(p.fragment)
        records.append({'name':name,'identity':identity,'writable':writable});writers.append((p.scheme,i,obj,None))
    return records,writers


def rewrite(parts,rule,key,target):
    records,writers=unpack(parts);rows=allocate(records,rule,key)
    return write_names(parts, writers, rows, target), rows


def write_names(parts, writers, rows, target):
    out=list(parts)
    dirty_yaml = {}
    for row,(kind,i,obj,doc) in zip(rows,writers):
        if not row['changed']:continue
        name=row['after']
        if target in {'surge','surfboard','loon','quan','quanx','mellow'} and any(c in name for c in ',=[];#'):
            raise RenameError('节点 '+row['before']+'：目标格式不能表达新名称中的分隔符。')
        if kind=='yaml':
            obj['name']=name
            dirty_yaml[i]=doc
        elif kind in {'v2rayn','v2rayng'}:
            obj['Remarks']=name
            original=urlsplit(parts[i])
            out[i]=original.scheme+'://'+original.netloc+'/'+encode(json.dumps(obj,ensure_ascii=False,separators=(',',':')))
        elif kind=='vmess':obj['ps']=name;out[i]='vmess://'+base64.b64encode(json.dumps(obj,ensure_ascii=False,separators=(',',':')).encode()).decode()
        elif kind=='ssr':
            head,fields=obj;fields=[(k,v) for k,v in fields if k!='remarks']+[('remarks',encode(name))]
            out[i]='ssr://'+encode(head+'/?'+urlencode(fields))
        else:out[i]=out[i].partition('#')[0]+'#'+quote(name,safe='')
    # One serialization per changed source document, never one per node.
    for i,doc in dirty_yaml.items():
        out[i]='data:text/plain;base64,'+base64.b64encode(yaml.safe_dump(doc,allow_unicode=True).encode()).decode()
    return out


def exported_names(target,raw,ini_sections):
    text=raw.decode() if isinstance(raw,bytes) else raw
    if target in {'clash','clashr','stash'}:
        doc=yaml.safe_load(text);nodes=doc.get('proxies',[]);names=[n['name'] for n in nodes]
        groups=doc.get('proxy-groups',[]);group_names=[g['name'] for g in groups]
        available=set(names+group_names+['DIRECT','REJECT','REJECT-DROP','PASS','COMPATIBLE'])
        for group in groups:
            for ref in group.get('proxies',[]):
                if ref not in available:raise RenameError('导出策略组引用不存在的节点或组。')
        if len(group_names)!=len(set(group_names)):raise RenameError('导出策略组名称重复。')
        if set(names)&set(group_names):raise RenameError('节点名称与策略组名称冲突。')
    elif target=='singbox':
        doc=json.loads(text);allrows=doc.get('outbounds',[])+doc.get('endpoints',[])
        names=[r['tag'] for r in allrows if r.get('server') or r.get('type')=='wireguard']
        available={r.get('tag') for r in allrows}
        for row in allrows:
            for ref in row.get('outbounds',[])+([row['default']] if row.get('default') else []):
                if ref not in available:raise RenameError('导出选择器引用不存在的节点或组。')
        if len([r.get('tag') for r in allrows])!=len(available):raise RenameError('导出节点或组名称重复。')
    elif target in ini_sections:
        section=re.search(r'^\['+re.escape(ini_sections[target])+r'\]\s*\n(.*?)(?=^\[|\Z)',text,re.M|re.I|re.S)
        if not section:raise RenameError('导出缺少节点段。')
        names=[]
        for line in section[1].splitlines():
            if not line.strip() or line.lstrip().startswith(('#',';')):continue
            if target=='quanx':
                m=re.search(r'(?:^|,)\s*tag\s*=\s*(.*?)(?:,|$)',line);name=m[1].strip() if m else None
            elif target=='mellow':
                values=next(csv.reader([line],skipinitialspace=True))
                name=values[0].strip() if len(values)>2 and values[1].strip().lower()!='builtin' else None
            else:
                name,sep,value=line.partition('=')
                protocol=value.split(',',1)[0].strip().lower()
                name=name.strip() if sep and protocol not in {'direct','reject','reject-tinygif'} else None
            if name:names.append(name)
        if target in {'surge','loon','surfboard'}:
            groups=re.search(r'^\[Proxy Group\]\s*\n(.*?)(?=^\[|\Z)',text,re.M|re.I|re.S)
            if groups:
                entries=[line.partition('=') for line in groups[1].splitlines() if line.strip() and not line.lstrip().startswith(('#',';'))]
                group_names=[name.strip() for name,sep,value in entries if sep]
                if set(names)&set(group_names):raise RenameError('节点名称与策略组名称冲突。')
                available=set(names+group_names+['DIRECT','REJECT','REJECT-TINYGIF'])
                for name,sep,value in entries:
                    if not sep:continue
                    fields=next(csv.reader([value],skipinitialspace=True))
                    for ref in fields[1:]:
                        ref=ref.strip()
                        if ref and '=' not in ref and ref not in available:raise RenameError('导出策略组引用不存在的节点或组。')
    elif target in {'ssd','sssub'}:
        doc=json.loads(decode(text[6:].strip())) if target=='ssd' else json.loads(text)
        nodes=doc if isinstance(doc,list) else doc['servers'];names=[n.get('remarks',n.get('name','')) for n in nodes]
    else:
        links=decode(text.strip()).decode().splitlines();records,_=unpack(links);names=[r['name'] for r in records]
    for name in names: valid_name(name)
    return names


class Snapshots:
    """TTL cache shared by workers in private volatile memory, never a public directory."""
    def __init__(self): self.path = None
    def connection(self):
        import sqlite3
        directory=Path(os.environ.get('OMNISUB_SNAPSHOT_DIR','/dev/shm/omnisub-preview'))
        directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        if directory.is_symlink() or directory.stat().st_uid != os.getuid() or directory.stat().st_mode & 0o077:
            raise RenameError('预览缓存目录权限不安全。')
        path=directory/'snapshots.sqlite3'
        conn=sqlite3.connect(path,timeout=5,isolation_level=None)
        os.chmod(path,0o600)
        conn.execute('CREATE TABLE IF NOT EXISTS snapshots (token TEXT PRIMARY KEY, owner TEXT, source TEXT, payload TEXT, expires REAL, size INTEGER)')
        return conn
    def put(self,owner,recipe,parts):
        payload=json.dumps(parts,ensure_ascii=False);size=len(payload.encode())
        conn=self.connection()
        try:
            conn.execute('BEGIN IMMEDIATE')
            conn.execute('DELETE FROM snapshots WHERE expires < ?',(time.time(),))
            count,volume=conn.execute('SELECT count(*),coalesce(sum(size),0) FROM snapshots').fetchone()
            if count>=64 or volume+size>32_000_000: raise RenameError('预览繁忙，请稍后重试。')
            token=secrets.token_urlsafe(32);expires=time.time()+300
            conn.execute('INSERT INTO snapshots VALUES (?,?,?,?,?,?)',(token,owner,recipe['sources'],payload,expires,size))
            conn.commit();return token,int(expires)
        finally:conn.close()
    def get(self,token,owner,recipe):
        conn=self.connection()
        try:
            conn.execute('DELETE FROM snapshots WHERE expires < ?',(time.time(),))
            row=conn.execute('SELECT owner,source,payload,expires FROM snapshots WHERE token=?',(token,)).fetchone()
            if not row or row[3]<time.time() or not secrets.compare_digest(row[0],owner):raise RenameError('预览已过期，请重新预览。')
            if row[1]!=recipe['sources']:raise RenameError('来源已改变，请重新预览。')
            return json.loads(row[2])
        finally:conn.close()
