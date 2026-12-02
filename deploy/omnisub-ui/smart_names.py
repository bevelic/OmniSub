"""Archived smart-v1 algorithm and dictionary. Never change v1 semantics in place."""
import hashlib
import hmac
import json
import re
import unicodedata
from decimal import Decimal
from rename_rules import REGIONS, RenameError, valid_name

VERSION = 'smart-v1'
ALIASES = {'US':['美国','美國','United States','USA'], 'KR':['韩国','韓國','South Korea','Korea'],
 'HK':['香港','Hong Kong'], 'TW':['台湾','台灣','Taiwan'], 'JP':['日本','Japan'],
 'SG':['新加坡','Singapore'], 'DE':['德国','德國','Germany'], 'GB':['英国','英國','United Kingdom'],
 'CA':['加拿大','Canada'], 'AU':['澳大利亚','Australia'], 'FR':['法国','法國','France']}
WORD_ALIASES = {'Netflix':['Netflix','奈飞','奈飛'], 'Disney+':['Disney+','Disney Plus'],
 'AI':['AI'], 'OpenAI':['OpenAI'], 'Claude':['Claude'], '解锁':['解锁','解鎖']}

def validate_rule(rule):
    if not isinstance(rule,dict) or rule.get('mode')!='smart' or set(rule)-{'mode','version','keep_multiplier','keep_words'}:
        raise RenameError('智能改名参数无效。')
    if rule.get('version',VERSION)!=VERSION:
        raise RenameError('不支持的智能改名版本。')
    if type(rule.get('keep_multiplier',False)) is not bool:
        raise RenameError('保留倍率必须为布尔值。')
    words=rule.get('keep_words',[])
    if not isinstance(words,list) or len(words)>16 or any(not isinstance(w,str) or not w.strip() or len(w)>40 or any(ord(c)<32 for c in w) for w in words):
        raise RenameError('保留词最多16项，每项1至40字符。')
    return {**rule,'version':VERSION}

def literal_pattern(word):
    return (r'(?<![A-Za-z0-9])' if word[0].isascii() and word[0].isalnum() else '')+re.escape(word)+(r'(?![A-Za-z0-9])' if word[-1].isascii() and word[-1].isalnum() else '')

def parse_name(name,rule):
    if not isinstance(name,str) or len(name)>512 or any(ord(c)<32 or ord(c)==127 for c in name):
        raise RenameError('原名称须为最多512字符且不含控制字符的文本。')
    text=unicodedata.normalize('NFKC',name)
    signals=[]
    for code in REGIONS:
        if code=='UK': continue
        # IN/NO require uppercase, delimited structured tokens, not ordinary words.
        flags=0 if code in {'IN','NO'} else re.I
        pattern=r'(?<![A-Za-z])'+code+r'(?![A-Za-z])'
        if code in {'IN','NO'}: pattern=r'(?:\[|【)'+code+r'(?=[\s\d_-]|\])'
        spans=[m.span() for m in re.finditer(pattern,text,flags)]
        for alias in [REGIONS[code]]+ALIASES.get(code,[]):
            spans += [m.span() for m in re.finditer(literal_pattern(alias),text,re.I)]
        if code=='GB': spans += [m.span() for m in re.finditer(r'(?<![A-Za-z])UK(?![A-Za-z])',text,re.I)]
        if spans: signals.append((code,spans))
    result={'region':None,'number':None,'number_source':'automatic','warnings':[], 'suffix':''}
    if len(signals)!=1:
        result['warnings']=['多个地区' if signals else '未识别地区，保留原名']
        return result
    code,spans=signals[0]; result['region']=code
    # Mask known numeric metadata before seeking route numbers.
    masked=text
    for pattern in [r'\b(?:hy2|hysteria2|tls\s*1[.]3|ipv[46])\b',r'\b\d{1,3}(?:\.\d{1,3}){3}\b',r'\b20\d\d[-/.]\d\d?[-/.]\d\d?\b',r'(?i)(?:x|×)\s*\d+(?:\.\d+)?|\d+(?:\.\d+)?\s*(?:倍|[GMK]bps|[GMK]B/s)',r':\d{2,5}\b',r'(?:port|端口)\s*[:：=]?\s*\d{1,5}\b',r'\b(?:tls|http|quic|hy|hysteria|vless|vmess)\s*\d+(?:\.\d+)*\b']:
        masked=re.sub(pattern,lambda m:' '*len(m[0]),masked,flags=re.I)
    candidates=[]
    for start,end in spans:
        m=re.match(r'[\s_\-:]*([0-9]{1,6})(?![0-9.])',masked[end:])
        if m: candidates.append(m[1])
    tail=re.search(r'(?<![\d.])([0-9]{1,6})\s*(?:\]|】|\))?\s*$',masked)
    if tail: candidates.append(tail[1])
    # A city/route suffix can touch its number (Seoul8) and may precede a
    # nonnumeric label. Metadata was masked above, so Hy2/TLS1.3 do not qualify.
    candidates.extend(m[1] for m in re.finditer(r'(?<![A-Za-z0-9])(?:[A-Za-z]{3,})([0-9]{1,6})(?![0-9.])',masked))
    # City/route suffix such as US Seattle 1; never use a numeric label in the middle.
    values={int(v) for v in candidates}
    if len(values)==1:
        result['number']=max(candidates,key=len); result['number_source']='original'
    elif values: result['warnings'].append('编号冲突，自动补号')
    multipliers={Decimal(x) for x in re.findall(r'(?i)(?:x|×)\s*(\d+(?:\.\d+)?)',text)}
    multipliers.update(Decimal(x) for x in re.findall(r'(\d+(?:\.\d+)?)\s*倍',text))
    suffix=[]
    if rule.get('keep_multiplier'):
        if len(multipliers)==1: suffix.append('x'+(lambda v: v.rstrip('0').rstrip('.') if '.' in v else v)(format(next(iter(multipliers)),'f')))
        elif len(multipliers)>1: result['warnings'].append('倍率冲突，已省略')
    for word in rule.get('keep_words',[]):
        aliases=sorted(WORD_ALIASES.get(word,[word]),key=len,reverse=True)
        matches=[m for alias in aliases for m in re.finditer(literal_pattern(alias),text,re.I)]
        # Skip qualified/negative claims instead of converting them into positive labels.
        if matches and not any(re.search(r'不支持|不解锁|未解锁|仅部分|部分支持|不|无|非|not\s+|no\s+|partial\s+',text[max(0,m.start()-12):m.start()],re.I) for m in matches):
            if word not in suffix:suffix.append(word)
    result['suffix']=' '.join(suffix)
    return result

def allocate(records,rule,key):
    rule=validate_rule(rule)
    if not 0<len(records)<=512: raise RenameError('一次支持1至512个节点。')
    rows=[]
    for record in records:
        info=parse_name(record['name'],rule)
        identity=json.dumps(record['identity'],sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
        rows.append({'before':record['name'],**info,'after':record['name'], '_id':hmac.new(key,identity,hashlib.sha256).digest(), '_writable':record.get('writable',True)})
    reserved={r['before'] for r in rows if not r['region'] or not r['_writable']}
    used={code:set() for code in REGIONS}
    # Reserve every original number before allocating any missing/duplicate number.
    for row in rows:
        if row['region'] and row['number'] is not None: used[row['region']].add(int(row['number']))
    assigned=set()
    for row in sorted(rows,key=lambda r:(r['_id'],r['before'])):
        if not row['_writable']:
            row['warnings'].append('来源没有可写名称，保留原样');continue
        code=row['region']
        if not code:continue
        number=row['number']; suffix=(' '+row['suffix']) if row['suffix'] else ''
        def display(n):return REGIONS[code]+' '+str(n).zfill(2)+suffix
        slot=(code,int(number)) if number is not None else None
        if number is None or slot in assigned or display(number) in reserved:
            n=1
            while n in used[code] or display(n) in reserved:n+=1
            number=str(n);used[code].add(n);row['number_source']='automatic'
        assigned.add((code,int(number)));row['number']=str(number).zfill(2)
        row['after']=valid_name(display(row['number']));reserved.add(row['after'])
    for row in rows:
        row['changed']=row['before']!=row['after']
        del row['_id'];del row['_writable'];del row['suffix']
    return rows
