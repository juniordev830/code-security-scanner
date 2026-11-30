"""Regras complementares locais. Nunca retornam o valor de credenciais."""
import ast
import re

SECRET_PATTERNS = (
    re.compile(r'\bgh[pousr]_[A-Za-z0-9]{36,255}\b'),
    re.compile(r'\bgithub_pat_[A-Za-z0-9_]{60,255}\b'),
    re.compile(r'\bAKIA[A-Z0-9]{16}\b'),
    re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
)


def additional_findings(source, path):
    found=[]
    def add(line, rule, severity, message):
        found.append({'line':line,'rule':rule,'severity':severity,'message':message})
    for line, text in enumerate(source.splitlines(),1):
        if any(pattern.search(text) for pattern in SECRET_PATTERNS):
            add(line,'SECRET-CREDENTIAL','high','Possible credential; rotate and inspect privately (value redacted)')
    if path.suffix.lower()=='.py':
        try: tree=ast.parse(source)
        except (SyntaxError,ValueError,RecursionError): return found
        for node in ast.walk(tree):
            if not isinstance(node,ast.Call):continue
            name=node.func.attr if isinstance(node.func,ast.Attribute) else getattr(node.func,'id','')
            if name in {'execute','executemany','executescript'} and node.args:
                sql=node.args[0]
                if isinstance(sql,(ast.JoinedStr,ast.BinOp)) or (isinstance(sql,ast.Call) and isinstance(sql.func,ast.Attribute) and sql.func.attr=='format'):
                    add(node.lineno,'PY-SQL-INTERPOLATION','medium' if isinstance(sql,ast.BinOp) else 'high','Interpolated SQL; use bound parameters')
            if name in {'get','post','put','request','Session','Client'} and any(k.arg=='verify' and isinstance(k.value,ast.Constant) and k.value.value is False for k in node.keywords):
                add(node.lineno,'TLS-VERIFY-DISABLED','high','TLS certificate verification disabled')
            if isinstance(node.func,ast.Attribute) and isinstance(node.func.value,ast.Name) and node.func.value.id in {'pickle','yaml'}:
                if node.func.value.id=='pickle' and name in {'load','loads'}:
                    add(node.lineno,'PY-UNSAFE-DESERIALIZE','high','Unsafe pickle deserialization; review trust boundary')
                elif name=='unsafe_load':
                    add(node.lineno,'PY-UNSAFE-DESERIALIZE','high','Unsafe YAML deserialization')
    if path.name.lower().startswith('dockerfile'):
        if re.search(r'^\s*USER\s+(?:root|0)(?:\s|$)',source,re.M|re.I):
            add(1,'DOCKER-ROOT','medium','Container explicitly selects root user')
        if re.search(r'^\s*(?:ENV|ARG)\s+(?:[A-Z_]*(?:TOKEN|PASSWORD|SECRET|API_KEY))\s*[= ]\s*[^$\s]',source,re.M):
            add(1,'DOCKER-SECRET','high','Possible credential baked into image configuration; inspect privately')
    if path.suffix.lower() in {'.yml','.yaml'} and '.github/workflows/' in path.as_posix():
        if 'pull_request_target' in source and re.search(r'github\.event\.pull_request\.head\.(?:sha|ref)',source):
            add(1,'CI-UNTRUSTED-HEAD','high','Privileged workflow references untrusted pull request head')
        if re.search(r'permissions:\s*write-all',source):
            add(1,'CI-WRITE-ALL','medium','Workflow grants broad write permissions')
        event_expression = re.compile(r'\$\{\{[^}]*github\.event\.(?:issue|pull_request)\.(?:title|body)\b')
        lines = source.splitlines()
        for i, line in enumerate(lines):
            step = re.match(r'^(\s*)(?:-\s+)?run:\s*(.*)
    return found
, line)
            if not step:
                continue
            indent = len(step.group(1)) + (2 if line.lstrip().startswith('- ') else 0)
            script = step.group(2)
            if re.fullmatch(r'[|>][0-9+-]*\s*(?:#.*)?', script):
                for following in lines[i+1:]:
                    if following.strip() and len(following) - len(following.lstrip()) <= indent:
                        break
                    script += '\n' + following
            if event_expression.search(script):
                add(i+1,'CI-SHELL-INTERPOLATION','high','Untrusted event text interpolated into shell command')
    return found
