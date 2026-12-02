"""Bounded node-name rules shared by preview and conversion. Requires google-re2==1.1.20251105."""
import time
import re
import re2

class RenameError(ValueError):
    pass

REGIONS = {
    "DE": "德国", "HK": "香港", "TW": "台湾", "JP": "日本", "SG": "新加坡",
    "US": "美国", "GB": "英国", "UK": "英国", "FR": "法国", "CA": "加拿大",
    "AU": "澳大利亚", "KR": "韩国", "CN": "中国", "MO": "澳门", "NL": "荷兰",
    "RU": "俄罗斯", "IN": "印度", "TR": "土耳其", "CH": "瑞士", "SE": "瑞典",
    "FI": "芬兰", "NO": "挪威", "IT": "意大利", "ES": "西班牙", "BR": "巴西",
    "MY": "马来西亚", "TH": "泰国", "VN": "越南", "PH": "菲律宾", "ID": "印度尼西亚",
    "NZ": "新西兰", "AE": "阿联酋", "ZA": "南非", "PL": "波兰", "IE": "爱尔兰",
    "IL": "以色列", "UA": "乌克兰", "AR": "阿根廷", "MX": "墨西哥", "PT": "葡萄牙",
}
REGION = re.compile(r"^(?:[\U0001F1E6-\U0001F1FF]{2}\s*)?\[([A-Za-z]{2})-([0-9]+)\].*$")
REFERENCE = re.compile(r"\$([1-9])")

def locked_name(name):
    return isinstance(name, str) and "🔒" in name

def valid_name(name):
    if not isinstance(name, str) or not name.strip() or len(name) > 512 or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise RenameError("节点名称须为非空文本，最多512字符，且不含控制字符。")
    if name.strip().upper() in {"DIRECT", "REJECT", "PROXY", "GLOBAL", "REJECT-DROP"}:
        raise RenameError("节点名称与保留路由名称冲突。")
    return name

def finish_name(before, after):
    if before == after: return after
    return valid_name(after)

class NameRule:
    def __init__(self, rule):
        if not isinstance(rule, dict) or not isinstance(rule.get("mode"), str) or rule.get("mode") not in {"region", "literal", "regex"}:
            raise RenameError("重命名模式无效。")
        self.rule = rule
        self.mode = rule["mode"]
        if self.mode == "region":
            if set(rule) != {"mode"}:
                raise RenameError("地区规则不接受额外参数。")
            return
        if set(rule) != {"mode", "find", "replace"}:
            raise RenameError("重命名规则字段无效。")
        self.find, self.replace = rule["find"], rule["replace"]
        if not isinstance(self.find, str) or not 0 < len(self.find) <= 256 or not isinstance(self.replace, str) or len(self.replace) > 256:
            raise RenameError("查找和替换文本各最多256字符，查找不能为空。")
        if any(ord(c) < 32 or ord(c) == 127 for c in self.find + self.replace):
            raise RenameError("规则不能包含控制字符。")
        if self.mode == "regex":
            try:
                options = re2.Options()
                options.max_mem = 2 * 1024 * 1024
                options.log_errors = False
                self.pattern = re2.compile(self.find, options=options)
            except re2.error:
                raise RenameError("正则表达式无效。")
            if self.pattern.groups > 9:
                raise RenameError("捕获组最多9个。")
            # Only $1..$9 substitutions are interpreted; reject other dollar escapes.
            if re.search(r"\$(?![1-9](?![0-9]))", self.replace):
                raise RenameError("替换中的引用仅支持$1至$9。")
            if any(int(n) > self.pattern.groups for n in REFERENCE.findall(self.replace)):
                raise RenameError("替换引用了不存在的捕获组。")
    def apply(self, name):
        if not isinstance(name,str) or len(name)>512 or any(ord(c)<32 or ord(c)==127 for c in name):
            raise RenameError("原名称须为最多512字符且不含控制字符的文本。")
        if not name.strip() or locked_name(name): return name, False
        try:
            if self.mode == "region":
                match = REGION.fullmatch(name)
                code = match[1].upper() if match else ""
                if code not in REGIONS:
                    return name, False
                flagcode = "GB" if code == "UK" else code
                flag = "".join(chr(0x1F1E6 + ord(c)-65) for c in flagcode)
                after = flag+" "+REGIONS[code]+" "+match[2]
                return finish_name(name,after), True
            if self.mode == "literal":
                matched = self.find in name
                return finish_name(name,name.replace(self.find, self.replace)), matched
            matched = False
            def replacement(match):
                nonlocal matched
                matched = True
                return REFERENCE.sub(lambda ref: match.group(int(ref[1])) or "", self.replace)
            after = self.pattern.sub(replacement, name)
            return finish_name(name,after), matched
        except TimeoutError:
            raise RenameError("正则处理超时，请简化表达式。")

class NameBatch:
    def __init__(self, rule):
        self.rule = NameRule(rule)
        self.spent = 0.0
        self.outputs = {}
        self.count = 0
    def add(self, before):
        self.count += 1
        if self.count > 512 or self.spent>.25:
            raise RenameError("重命名超过处理预算，请简化规则。")
        started=time.monotonic()
        after,matched = self.rule.apply(before)
        self.spent += time.monotonic()-started
        if self.spent>.25:
            raise RenameError("重命名超过处理预算，请简化规则。")
        if after in self.outputs and self.outputs[after] != before:
            raise RenameError("重命名产生重复名称，请调整规则。")
        self.outputs[after] = before
        return {"before":before,"after":after,"matched":matched,"changed":before != after}

def rename_names(rule, names):
    if not isinstance(names, list) or not 0 < len(names) <= 512:
        raise RenameError("一次预览支持1至512个名称。")
    batch=NameBatch(rule)
    return [batch.add(name) for name in names]
