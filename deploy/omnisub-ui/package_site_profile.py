"""Package one owner-reviewed carrier YAML into a private, content-addressed file."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
import yaml
import site_profiles

def prepare(source, title, target, order):
    if target not in ('clash','stash'):
        raise ValueError('不支持的客户端。')
    cfg = yaml.safe_load(source)
    providers = cfg.pop('proxy-providers', {})
    if not isinstance(providers,dict) or len(providers)!=1:
        raise ValueError('需要一个待替换的订阅源。')
    provider, spec = next(iter(providers.items()))
    if not isinstance(spec,dict) or spec.get('type', 'http' if target=='stash' else '')!='http' or '{{' not in spec.get('url',''):
        raise ValueError('未识别模板的订阅变量。')
    count=0
    for g in cfg['proxy-groups']:
        if 'use' in g:
            if g['use'] != [provider]:
                raise ValueError('策略组引用的订阅源无效。')
            g['use']=['input'];count+=1
    if not count:
        raise ValueError('没有使用输入节点的策略组。')
    # Router listeners, dashboard credentials and authentication belong to the
    # installed client. Never ship them as part of a generated subscription.
    for key in ('external-controller','external-controller-tls','secret','authentication',
                'bind-address','port','socks-port','redir-port','tproxy-port','external-ui',
                'external-ui-name','external-ui-url'):
        cfg.pop(key,None)
    cfg['allow-lan']=False
    if isinstance(cfg.get('dns'),dict):
        cfg['dns'].pop('listen',None)
    obj=dict(format=2,title=title,targets=[target],locked=True,sort_order=order,config=cfg)
    if any(x in json.dumps(obj, ensure_ascii=False) for x in ('{{','{%')):
        raise ValueError('模板中仍有未处理的变量。')
    return site_profiles.validate(obj)

def write_profile(obj, directory):
    raw=json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
    ref='site-'+hashlib.sha256(raw).hexdigest()[:24]
    destination=Path(directory)
    destination.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=destination)
    try:
        with os.fdopen(fd,'wb') as stream:stream.write(raw)
        os.replace(tmp,destination/(ref+'.json'))
    finally:
        Path(tmp).unlink(missing_ok=True)
    return ref

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source',type=Path)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--title',required=True)
    parser.add_argument('--target',required=True,choices=('clash','stash'))
    parser.add_argument('--order',required=True,type=int)
    args=parser.parse_args()
    try:
        print(write_profile(prepare(args.source.read_text(),args.title,args.target,args.order),args.directory))
    except (KeyError,TypeError,OSError,ValueError,yaml.YAMLError):
        parser.exit(1, '模板无法打包，请在私有环境核对结构、引用和字段。\n')
