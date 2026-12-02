"""Archived smart-v1 algorithm and dictionary. Never change v1 semantics in place."""
import hashlib
import hmac
import json
import re
import unicodedata
from decimal import Decimal
from rename_rules import locked_name, REGIONS, RenameError, valid_name
from region_data import REGION_NAMES

VERSION = 'smart-v1'
# This dictionary is part of smart-v1; the legacy region dictionary is unchanged.
COUNTRIES = {**REGIONS, 'PK':'巴基斯坦','SA':'沙特阿拉伯','IS':'冰岛','AT':'奥地利','BE':'比利时',
 'DK':'丹麦','CZ':'捷克','HU':'匈牙利','RO':'罗马尼亚','GR':'希腊','LU':'卢森堡','CL':'智利',
 'CO':'哥伦比亚','PE':'秘鲁','EG':'埃及','NG':'尼日利亚','BD':'孟加拉国'}
ALIASES = {
 'US':['美國','United States','USA','Seattle','西雅图','西雅圖','Los Angeles','洛杉矶','洛杉磯','New York','纽约','紐約'],
 'KR':['韓國','South Korea','Korea','Seoul','首尔','首爾','Busan','釜山'],
 'HK':['Hong Kong','Hongkong'], 'TW':['台灣','Taiwan','Taipei','台北'],
 'JP':['Japan','Tokyo','东京','東京','Osaka','大阪'], 'SG':['Singapore','狮城','獅城'],
 'DE':['德國','Germany','Frankfurt','法兰克福','法蘭克福','Berlin','柏林'],
 'GB':['英國','United Kingdom','Britain','London','伦敦','倫敦'],
 'CA':['Canada','Toronto','多伦多','多倫多','Vancouver','温哥华','溫哥華'],
 'AU':['Australia','Sydney','悉尼','Melbourne','墨尔本','墨爾本'],
 'FR':['法國','France','Paris','巴黎'], 'CN':['中國','China','Beijing','北京','Shanghai','上海','Guangzhou','广州','廣州','Shenzhen','深圳'],
 'MO':['澳門','Macao','Macau'], 'NL':['Netherlands','Holland','Amsterdam','阿姆斯特丹'],
 'RU':['俄羅斯','Russia','Moscow','莫斯科'], 'IN':['India','Mumbai','孟买','孟買','New Delhi','新德里'],
 'TR':['Turkey','Türkiye','Istanbul','伊斯坦布尔','伊斯坦布爾'], 'CH':['Switzerland','Zurich','苏黎世','蘇黎世'],
 'SE':['Sweden','Stockholm','斯德哥尔摩','斯德哥爾摩'], 'FI':['Finland','Helsinki','赫尔辛基','赫爾辛基'],
 'NO':['Norway','Oslo','奥斯陆','奧斯陸'], 'IT':['Italy','Milan','米兰','米蘭'],
 'ES':['Spain','Madrid','马德里','馬德里'], 'BR':['Brazil','São Paulo','Sao Paulo','圣保罗','聖保羅'],
 'MY':['馬來西亞','Malaysia','Kuala Lumpur','吉隆坡'], 'TH':['Thailand','Bangkok','曼谷'],
 'VN':['Vietnam','Hanoi','河内','河內'], 'PH':['菲律賓','Philippines','Manila','马尼拉','馬尼拉'],
 'ID':['Indonesia','Jakarta','雅加达','雅加達'], 'NZ':['新西蘭','New Zealand','Auckland','奥克兰','奧克蘭'],
 'AE':['阿聯酋','United Arab Emirates','Dubai','迪拜'], 'ZA':['South Africa','Johannesburg','约翰内斯堡','約翰內斯堡'],
 'PL':['Poland','Warsaw','华沙','華沙'], 'IE':['愛爾蘭','Ireland','Dublin','都柏林'],
 'IL':['Israel','Tel Aviv','特拉维夫','特拉維夫'], 'UA':['烏克蘭','Ukraine','Kyiv','基辅','基輔'],
 'AR':['Argentina','Buenos Aires','布宜诺斯艾利斯'], 'MX':['Mexico','墨西哥城','Mexico City'],
 'PT':['Portugal','Lisbon','里斯本'], 'PK':['Pakistan'],'SA':['Saudi Arabia'], 'IS':['冰島','Iceland'],
 'AT':['奧地利','Austria','Vienna','维也纳','維也納'], 'BE':['Belgium','Brussels','布鲁塞尔','布魯塞爾'],
 'DK':['丹麥','Denmark','Copenhagen','哥本哈根'], 'CZ':['Czechia','Czech Republic','Prague','布拉格'],
 'HU':['Hungary','Budapest','布达佩斯','布達佩斯'], 'RO':['羅馬尼亞','Romania'], 'GR':['希臘','Greece'],
 'LU':['盧森堡','Luxembourg'], 'CL':['Chile'], 'CO':['哥倫比亞','Colombia'],
 'PE':['秘魯','Peru'], 'EG':['Egypt'],'NG':['尼日利亞','Nigeria'], 'BD':['孟加拉國','Bangladesh'],
}
WORD_ALIASES = {'Netflix':['Netflix','奈飞','奈飛'], 'Disney+':['Disney+','Disney Plus','Disney'],
 'AI':['AI'], 'OpenAI':['OpenAI'], 'Claude':['Claude'], '解锁':['解锁','解鎖']}


def region_patterns():
    result=[]
    for code in COUNTRIES:
        if code=='UK':continue
        pattern=r'(?<![A-Za-z])'+code+r'(?![A-Za-z])'
        if code in {'IN','NO','IS','AT','BE','IT','MY'}:pattern=r'(?:\[|【)'+code+r'(?=[\s\d_-]|\])'
        result.append((code,re.compile(pattern,0 if code in {'IN','NO','IS','AT','BE','IT','MY'} else re.I)))
        aliases=set([COUNTRIES[code]]+ALIASES.get(code,[])+(['UK'] if code=='GB' else []))
        patterns=[]
        for alias in sorted(aliases,key=len,reverse=True):
            patterns.append((r'(?<![A-Za-z])' if alias[0].isascii() and alias[0].isalpha() else '')+re.escape(alias)+(r'(?![A-Za-z])' if alias[-1].isascii() and alias[-1].isalpha() else ''))
        result.append((code,re.compile('|'.join(patterns),re.I)))
    return result

REGION_PATTERNS=region_patterns()
FLAG=re.compile(r'[\U0001F1E6-\U0001F1FF]{2}')

def validate_rule(rule):
    if not isinstance(rule,dict) or rule.get('mode')!='smart' or set(rule)-{'mode','version','keep_multiplier','keep_words','numbering'}:
        raise RenameError('智能改名参数无效。')
    version=rule.get('version',VERSION)
    if version not in (VERSION,'smart-v2'):
        raise RenameError('不支持的智能改名版本。')
    if 'numbering' in rule and (version != 'smart-v2' or rule['numbering'] not in ('preserve','sequential')):
        raise RenameError('编号方式无效。')
    if type(rule.get('keep_multiplier',False)) is not bool:
        raise RenameError('保留倍率必须为布尔值。')
    words=rule.get('keep_words',[])
    if not isinstance(words,list) or len(words)>16 or any(not isinstance(w,str) or not w.strip() or len(w)>40 or any(ord(c)<32 for c in w) for w in words):
        raise RenameError('保留词最多16项，每项1至40字符。')
    return {**rule,'version':version}

def literal_pattern(word):
    return (r'(?<![A-Za-z0-9])' if word[0].isascii() and word[0].isalnum() else '')+re.escape(word)+(r'(?![A-Za-z0-9])' if word[-1].isascii() and word[-1].isalnum() else '')

def parse_name(name,rule):
    if rule.get('version') == 'smart-v2':
        return parse_v2(name,rule)
    if not isinstance(name,str) or len(name)>512 or any(ord(c)<32 or ord(c)==127 for c in name):
        raise RenameError('原名称须为最多512字符且不含控制字符的文本。')
    text=unicodedata.normalize('NFKC',name)
    evidence={}
    for code,pattern in REGION_PATTERNS:
        spans=[m.span() for m in pattern.finditer(text)]
        if spans:evidence.setdefault(code,[]).extend(spans)
    for match in FLAG.finditer(text):
        code=''.join(chr(ord(c)-0x1F1E6+65) for c in match[0])
        if code in COUNTRIES and code != 'UK':
            evidence.setdefault(code,[]).append(match.span())
    signals=list(evidence.items())
    result={'region':None,'number':None,'number_source':'automatic','warnings':[], 'suffix':''}
    if len(signals)!=1:
        result['warnings']=['多个地区' if signals else '未识别地区，保留原名']
        return result
    code,spans=signals[0]; result['region']=code
    # Mask known numeric metadata before seeking route numbers.
    masked=text
    for pattern in [r'\b(?:hy2|hysteria2|tls\s*1[.]3|ipv[46])\b',r'\b\d{1,3}(?:\.\d{1,3}){3}\b',r'\b20\d\d[-/.]\d\d?[-/.]\d\d?\b',r'(?i)(?:x|×)\s*\d+(?:\.\d+)?|\d+(?:\.\d+)?\s*(?:倍|[GMK]bps|[GMK]B/s)',r':\d{2,5}\b',r'(?:port|端口)\s*[:：=]?\s*\d{1,5}\b',r'\b(?:tls|http|quic|hy|hysteria|vless|vmess)\s*\d+(?:\.\d+)*\b']:
        masked=re.sub(pattern,lambda m:' '*len(m[0]),masked,flags=re.I)
    # Selected literal labels may contain numbers; they are labels, not route IDs.
    for selected in rule.get('keep_words',[]):
        canonical='Disney+' if selected in {'Disney','Disney Plus'} else selected
        for alias in WORD_ALIASES.get(canonical,[canonical]):
            masked=re.sub(literal_pattern(alias),lambda m:' '*len(m[0]),masked,flags=re.I)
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
    for selected in rule.get('keep_words',[]):
        word='Disney+' if selected in {'Disney','Disney Plus'} else selected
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
        rows.append({'before':record['name'],**info,'after':record['name'], '_id':hmac.new(key,identity,hashlib.sha256).digest(), '_writable':record.get('writable',True), '_locked':locked_name(record['name'])})
    reserved={r['before'] for r in rows if not r['region'] or not r['_writable'] or r['_locked']}
    display_names=V2_COUNTRIES if rule.get('version')=='smart-v2' else COUNTRIES
    used={code:set() for code in display_names}
    # Reserve every original number before allocating any missing/duplicate number.
    for row in rows:
        if row['region'] and row['number'] is not None: used[row['region']].add(int(row['number']))
    assigned=set()
    ordered = rows if rule.get('version') == 'smart-v2' and rule.get('numbering') == 'sequential' else sorted(rows,key=lambda r:(r['_id'],r['before']))
    for row in ordered:
        if row['_locked']: continue
        if not row['_writable']:
            row['warnings'].append('来源没有可写名称，保留原样');continue
        code=row['region']
        if not code:continue
        number=row['number']; suffix=(' '+row['suffix']) if row['suffix'] else ''
        def display(n):return display_names[code]+' '+str(n).zfill(2)+suffix
        slot=(code,int(number)) if number is not None else None
        if number is None or slot in assigned or display(number) in reserved:
            n=1
            while n in used[code] or display(n) in reserved:n+=1
            number=str(n);used[code].add(n);row['number_source']='automatic'
        assigned.add((code,int(number)));row['number']=str(number).zfill(2)
        row['after']=valid_name(display(row['number']));reserved.add(row['after'])
    for row in rows:
        row['changed']=row['before']!=row['after']
        del row['_id'];del row['_writable'];del row['_locked'];del row['suffix']
    return rows


# smart-v2 is separately dispatched: old recipes without a version remain smart-v1.
AIRPORTS = {
 'JP': ['NRT','HND','KIX','ITM','NGO','FUK','CTS','Nagoya','名古屋','Fukuoka','福冈','福岡','Sapporo','札幌'],
 'KR': ['ICN','GMP','PUS','Daejeon','大田'],
 'US': ['LAX','JFK','SFO','SEA','ORD','IAD','DFW','SJC','EWR','San Jose','圣何塞','聖何塞','San Francisco','旧金山','舊金山','Chicago','芝加哥','Dallas','达拉斯'],
 'HK':['HKG'], 'TW':['TPE','KHH'], 'SG':['SIN'], 'GB':['LHR','MAN'],
 'DE':['FRA','MUC'], 'FR':['CDG'], 'CA':['YYZ','YVR'], 'AU':['SYD','MEL'],
 'NL':['AMS'], 'IN':['BOM','DEL'], 'TH':['BKK'], 'MY':['KUL'], 'ID':['CGK'],
 'PH':['MNL'], 'VN':['HAN','SGN'], 'AE':['DXB'], 'CN':['PEK','PVG','CAN','SZX'],
}


# Existing short local labels win over generated administrative long names.
V2_COUNTRIES={code:COUNTRIES.get(code,names[0]) for code,names in REGION_NAMES.items()}
AIRPORTS.update({
 'JP':AIRPORTS['JP']+['TYO','OSA','OKA','Kobe','神户','神戶','Yokohama','横滨','橫濱'],
 'KR':AIRPORTS['KR']+['SEL','CJU','Jeju','济州','濟州','Incheon','仁川'],
 'US':AIRPORTS['US']+['NYC','CHI','WAS','ATL','BOS','MIA','DEN','LAS','PHX','PDX','San Diego','圣迭戈','聖地牙哥','Atlanta','亚特兰大','Boston','波士顿','Miami','迈阿密','迈阿密','Denver','丹佛','Las Vegas','拉斯维加斯','Phoenix','凤凰城','Portland','波特兰'],
 'GB':AIRPORTS['GB']+['LON','London','Manchester','曼彻斯特'],
 'FR':AIRPORTS['FR']+['PAR','ORY','Marseille','马赛'],
 'DE':AIRPORTS['DE']+['BER','DUS','HAM','Munich','慕尼黑','Dusseldorf','杜塞尔多夫'],
 'CA':AIRPORTS['CA']+['YTO','YUL','Montreal','蒙特利尔'],
 'AU':AIRPORTS['AU']+['BNE','PER','Brisbane','布里斯班','Perth','珀斯'],
 'BR':['GRU','GIG','SAO','Rio de Janeiro','里约热内卢'],
 'IN':AIRPORTS['IN']+['BLR','MAA','HYD','Bangalore','班加罗尔','Chennai','钦奈','Hyderabad','海得拉巴'],
 'TR':['IST','Istanbul','伊斯坦布尔'], 'CH':['ZRH','GVA','Geneva','日内瓦'],
 'IT':['MIL','ROM','MXP','FCO','Rome','罗马'], 'ES':['MAD','BCN','Barcelona','巴塞罗那'],
 'ZA':['JNB','CPT','Cape Town','开普敦'], 'NZ':['AKL','WLG','Wellington','惠灵顿'],
 'RU':['MOW','SVO','DME','LED','Saint Petersburg','圣彼得堡'],
 'FI':['HEL'], 'SE':['ARN'], 'NO':['OSL'], 'PL':['WAW'], 'IE':['DUB'],
 'PT':['LIS'], 'AT':['VIE'], 'BE':['BRU'], 'CZ':['PRG'], 'DK':['CPH'],
 'HU':['BUD'], 'RO':['OTP'], 'GR':['ATH'], 'IS':['KEF'], 'IL':['TLV'],
 'MX':['MEX'], 'CL':['SCL'], 'AR':['EZE','BUE'], 'CO':['BOG'], 'PE':['LIM'],
 'EG':['CAI'], 'SA':['RUH','JED'], 'BD':['DAC'], 'PK':['KHI','ISB'],
 'NG':['LOS'], 'KE':['NBO'], 'MA':['CMN'], 'KZ':['ALA'], 'UZ':['TAS'],
 'KH':['PNH'], 'NP':['KTM'], 'LK':['CMB'], 'MM':['RGN'], 'LA':['VTE'],
 'CN':AIRPORTS['CN']+['BJS','SHA','CTU','CKG','Chengdu','成都','Chongqing','重庆'],
})

def v2_patterns():
    result=[]
    ambiguous={'IN','NO','IS','AT','BE','IT','MY','AS','TO','DO','BY','ME','AM','SO','ID','IO','MS','PS','CC','CD','CF','CV','FM','GP','VC','SH','RS','GA','IM','GI'}
    service_codes={'AI','TV','SS','WS','SD','AD'}
    for code in V2_COUNTRIES:
        aliases=set([V2_COUNTRIES[code],*REGION_NAMES[code]]+ALIASES.get(code,[])+AIRPORTS.get(code,[])+(['UK'] if code == 'GB' else []))
        fragments=[]
        for alias in sorted({unicodedata.normalize('NFKC',value) for value in aliases},key=len,reverse=True):
            fragments.append((r'(?<![A-Za-z])' if alias[0].isascii() else '')+re.escape(alias)+(r'(?![A-Za-z])' if alias[-1].isascii() else ''))
        result.append((code,re.compile('|'.join(fragments),re.I)))
        bracket=r'(?<=[\[【])'+code+r'(?=[\s\d_-]|\]|】)'
        numbered=r'(?<![A-Za-z])'+code+r'(?=[ _-]*[0-9]{1,6}(?![0-9.]))'
        iso=r'(?<=[\[【])ISO[: -]'+code+r'(?=[\s\d_-]|\]|】)' if code in service_codes else '(?:'+bracket+'|'+numbered+')' if code in ambiguous else r'(?<![A-Za-z])'+code+r'(?![A-Za-z])'
        result.append((code,re.compile(iso)))
    return result


V2_PATTERNS=v2_patterns()
V2_WORD_ALIASES={**WORD_ALIASES, '游戏':['游戏','遊戲','Gaming'], '家宽':['家宽','家寬','住宅','Residential'],
 '原生':['原生','Native'], '流媒体':['流媒体','流媒體','Streaming'],
 'IPLC':['IPLC'], 'IEPL':['IEPL'], 'BGP':['BGP'], 'CN2':['CN2'], 'GIA':['GIA']}


def parse_v2(name,rule):
    if not isinstance(name,str) or len(name)>512 or any(ord(c)<32 or ord(c)==127 for c in name):
        raise RenameError('原名称须为最多512字符且不含控制字符的文本。')
    text=unicodedata.normalize('NFKC',name)
    evidence={}
    region_text=re.sub(r'(?i)(?<![A-Za-z0-9])CN2(?![A-Za-z0-9])',lambda match:' '*len(match[0]),text)
    signals=[(code,match.span()) for code,pattern in V2_PATTERNS for match in pattern.finditer(region_text)]
    # Prefer a full country/city name over nested names (e.g. Papua New Guinea).
    for code,(start,end) in signals:
        if not any(other!=code and a<=start and end<=b and (a<start or end<b) for other,(a,b) in signals):
            evidence.setdefault(code,[]).append((start,end))
    for match in FLAG.finditer(text):
        code=''.join(chr(ord(c)-0x1F1E6+65) for c in match[0])
        if code in V2_COUNTRIES: evidence.setdefault(code,[]).append(match.span())
    result={'region':None,'number':None,'number_source':'automatic','warnings':[],'suffix':''}
    if len(evidence)!=1:
        result['warnings']=['多个地区，保留原名' if evidence else '未识别地区，保留原名']
        return result
    code,spans=next(iter(evidence.items()));result['region']=code
    multiplier_pattern=r'(?i)(?<![A-Za-z0-9])(?:x|×)\s*(\d+(?:\.\d+)?)(?![\d.])|(?<![A-Za-z0-9.])(\d+(?:\.\d+)?)\s*(?:倍|[x×](?![A-Za-z0-9.]))'
    multipliers={Decimal(a or b) for a,b in re.findall(multiplier_pattern,text)}
    masked=text
    metadata=[multiplier_pattern,r'\b(?:hy2|hysteria2|tls\s*1[.]3|ipv[46])\b',r'\b\d{1,3}(?:\.\d{1,3}){3}\b',r'\b20\d\d[-/.]\d\d?[-/.]\d\d?\b',r'\d+(?:\.\d+)?\s*(?:[GMK]bps|[GMK]B/s)',r':\d{2,5}\b',r'(?:port|端口)\s*[:：=]?\s*\d{1,5}\b',r'\b(?:tls|http|quic|hy|hysteria|vless|vmess)\s*\d+(?:\.\d+)*\b']
    for expression in metadata:
        masked=re.sub(expression,lambda match:' '*len(match[0]),masked,flags=re.I)
    # Mask business labels before route-number extraction, including CN2.
    for word,aliases in V2_WORD_ALIASES.items():
        for alias in aliases: masked=re.sub(literal_pattern(alias),lambda match:' '*len(match[0]),masked,flags=re.I)
    candidates=[]
    if rule.get('numbering','preserve') != 'sequential':
        for start,end in spans:
            match=re.match(r'[\s_\-#|:]*([0-9]{1,6})(?![0-9.])',masked[end:])
            if match:candidates.append(match[1])
        tail=re.search(r'(?<![A-Za-z0-9.])([0-9]{1,6})\s*(?:\]|】|\))?\s*$',masked)
        if tail:candidates.append(tail[1])
        values={int(value) for value in candidates}
        if len(values)==1:result.update(number=max(candidates,key=len),number_source='original')
        elif values:result['warnings'].append('编号冲突，自动补号')
    suffix=[]
    if rule.get('keep_multiplier'):
        if len(multipliers)==1:
            value=format(next(iter(multipliers)),'f')
            suffix.append('x'+(value.rstrip('0').rstrip('.') if '.' in value else value))
        elif len(multipliers)>1:result['warnings'].append('倍率冲突，已省略')
    for selected in rule.get('keep_words',[]):
        word='Disney+' if selected in ('Disney','Disney Plus') else selected
        matches=[match for alias in V2_WORD_ALIASES.get(word,[word]) for match in re.finditer(literal_pattern(alias),text,re.I)]
        negative=r'不支持|不解锁|未解锁|仅部分|部分支持|不|无|非|not\s+|no\s+|partial\s+'
        if matches and not any(re.search(negative,text[max(0,m.start()-12):m.start()],re.I) or re.match(r'\s*(?:不支持|未解锁|不可用|失败|unavailable|unsupported|blocked|not\b)',text[m.end():],re.I) for m in matches):
            if word not in suffix:suffix.append(word)
    result['suffix']=' '.join(suffix)
    return result
