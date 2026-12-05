import argparse, json, os, threading, time, socket, selectors, ipaddress
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse
from dataclasses import dataclass, field
from typing import List, Optional

LOG_PATH = 'logs/events.jsonl'
LOCK = threading.RLock()

def jlog(obj):
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    with open(LOG_PATH, 'a', encoding='utf-8') as f:
        f.write(json.dumps(obj, ensure_ascii=False) + '\n')
    if obj.get('action') == 'deny':
        obj['reason'] = f"rule:{obj['rule_id']}"
        obj['protocol'] = obj['event'].split('.')[0].upper()
        with open(os.path.join(os.path.dirname(LOG_PATH), 'rejected.jsonl'), 'a', encoding='utf-8') as f:
            f.write(json.dumps(obj, ensure_ascii=False) + '\n')

@dataclass(order=True)
class Rule:
    priority: int
    id: int = field(compare=False, default=0)
    action: str = field(compare=False, default='deny')  # 'allow' | 'deny'
    src_ip_cidr: str = field(compare=False, default='0.0.0.0/0')
    dst_ip_cidr: str = field(compare=False, default='0.0.0.0/0')
    src_port: int = field(compare=False, default=0)     # 0 = any
    dst_port: int = field(compare=False, default=0)
    proto: str = field(compare=False, default='TCP')    # 'TCP' | 'UDP'
    enabled: bool = field(compare=False, default=True)
    direction: str = field(compare=False, default='in')

    def matches(self, src_ip, dst_ip, src_port, dst_port, proto, direction):
        if not self.enabled: return False
        if self.direction != direction: return False
        if self.proto.upper() != proto.upper(): return False
        try:
            if ipaddress.ip_address(src_ip) not in ipaddress.ip_network(self.src_ip_cidr, strict=False):
                return False
            if ipaddress.ip_address(dst_ip) not in ipaddress.ip_network(self.dst_ip_cidr, strict=False):
                return False
        except Exception:
            return False
        if self.src_port and self.src_port != src_port: return False
        if self.dst_port and self.dst_port != dst_port: return False
        return True

class RuleSet:
    def __init__(self, rules=None):
        self.rules: List[Rule] = sorted(rules or [])
        self.next_id = (max((r.id for r in self.rules), default=0) + 1)

    def to_dict(self):
        return [r.__dict__ for r in self.rules]

    def add(self, r: Rule):
        r.proto = r.proto.upper()
        r.src_ip_cidr = str(ipaddress.IPv4Network(r.src_ip_cidr, strict=False))
        r.dst_ip_cidr = str(ipaddress.IPv4Network(r.dst_ip_cidr, strict=False))
        if r.action not in ('allow', 'deny') or r.proto not in ('TCP', 'UDP') or r.direction not in ('in', 'out'):
            raise ValueError('Invalid action, protocol or direction')
        if any(not 0 <= port <= 65535 for port in (r.src_port, r.dst_port)):
            raise ValueError('Invalid port')
        with LOCK:
            for x in self.rules:
                if x.proto != r.proto or x.direction != r.direction:
                    continue
                left = (x.src_ip_cidr, x.dst_ip_cidr, x.src_port, x.dst_port)
                right = (r.src_ip_cidr, r.dst_ip_cidr, r.src_port, r.dst_port)
                if left == right and x.action == r.action:
                    return {'warning': 'duplicate_rule', 'existing_id': x.id}
                if x.priority == r.priority and x.action != r.action and all(
                    ipaddress.IPv4Network(a).overlaps(ipaddress.IPv4Network(b))
                    for a, b in zip(left[:2], right[:2])
                ) and all(not a or not b or a == b for a, b in zip(left[2:], right[2:])):
                    return {'warning': 'conflict_same_priority', 'existing_id': x.id}
            r.id = self.next_id
            self.next_id += 1
            self.rules = sorted([*self.rules, r])
            return {'id': r.id}

    def remove(self, rid:int):
        self.rules = [r for r in self.rules if r.id != rid]

    def update(self, rid:int, enabled: bool):
        if type(enabled) is not bool:
            raise ValueError('enabled must be a boolean')
        for r in self.rules:
            if r.id == rid:
                r.enabled = enabled
                return True
        return False

    def decide(self, src_ip, dst_ip, src_port, dst_port, proto, direction='in'):
        for r in self.rules:
            if r.matches(src_ip, dst_ip, src_port, dst_port, proto, direction):
                return r.action, r.id
        return 'allow', 0  # implicit allow


def allowed(table, src, dst, protocol, event, **extra):
    for direction in ('in', 'out'):
        action, rid = table.decide(src[0], dst[0], src[1], dst[1], protocol, direction)
        if action == 'deny':
            jlog(dict(ts=time.time(), event=event, src=src, dst=dst, action=action,
                      rule_id=rid, direction=direction, **extra))
            return False
    jlog(dict(ts=time.time(), event=event, src=src, dst=dst, action='allow', rule_id=0, **extra))
    return True

# TCP proxy
def tcp_proxy(listen_host, listen_port, target_host, target_port, ruleset: RuleSet):
    sel = selectors.DefaultSelector()
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((listen_host, listen_port)); ls.listen(128); ls.setblocking(False)
    sel.register(ls, selectors.EVENT_READ)

    def accept(sock):
        conn, addr = sock.accept(); conn.setblocking(False)
        src_ip, src_port = addr[0], addr[1]
        dst_ip = socket.gethostbyname(target_host); dst_port = target_port
        if not allowed(ruleset, addr, (dst_ip, dst_port), 'TCP', 'tcp.connect'):
            conn.close(); return
        try:
            upstream = socket.create_connection((target_host, target_port), timeout=5)
            upstream.setblocking(False)
        except Exception as e:
            jlog({'ts': time.time(), 'event':'tcp.error', 'src':addr, 'dst':[target_host,target_port], 'err':str(e)})
            conn.close(); return
        sel.register(conn, selectors.EVENT_READ, data=('c', upstream))
        sel.register(upstream, selectors.EVENT_READ, data=('u', conn))

    def forward(src, dst, tag):
        try:
            data = src.recv(4096)
            if not data:
                sel.unregister(src); sel.unregister(dst); src.close(); dst.close(); return
            dst.sendall(data)
        except Exception:
            try:
                sel.unregister(src); sel.unregister(dst)
            except Exception: pass
            src.close(); dst.close()

    while True:
        for key,mask in sel.select(timeout=1):
            if key.fileobj is ls:
                accept(ls)
            else:
                role, peer = key.data
                forward(key.fileobj, peer, role)

# UDP relay
def udp_proxy(listen_host, listen_port, target_host, target_port, ruleset: RuleSet):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((listen_host, listen_port))
    while True:
        data, addr = sock.recvfrom(65535)
        src_ip, src_port = addr
        dst_ip = socket.gethostbyname(target_host); dst_port = target_port
        if not allowed(ruleset, addr, (dst_ip, dst_port), 'UDP', 'udp.packet', bytes=len(data)):
            continue
        # send to target and relay back response (best-effort)
        try:
            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            upstream.settimeout(2)
            upstream.sendto(data, (dst_ip, dst_port))
            try:
                resp, _ = upstream.recvfrom(65535)
                sock.sendto(resp, addr)
            except socket.timeout:
                pass
            upstream.close()
        except Exception as e:
            jlog({'ts': time.time(), 'event':'udp.error', 'err':str(e)})

# Admin API (stdlib http.server)
class Admin(BaseHTTPRequestHandler):
    def _json(self, code, payload):
        self.send_response(code); self.send_header('Content-Type','application/json'); self.end_headers()
        self.wfile.write(json.dumps(payload, ensure_ascii=False).encode())

    def do_GET(self):
        if self.path.startswith('/rules'):
            self._json(200, rules.ruleset.to_dict())
        else:
            self._json(404, {'error':'not_found'})

    def do_POST(self):
        if self.path.startswith('/rules'):
            ln = int(self.headers.get('Content-Length','0'))
            body = json.loads(self.rfile.read(ln) or b'{}')
            try:
                r = Rule(priority=int(body.get('priority',100)),
                         action=body.get('action','deny'),
                         src_ip_cidr=body.get('src_ip_cidr','0.0.0.0/0'),
                         dst_ip_cidr=body.get('dst_ip_cidr','0.0.0.0/0'),
                         src_port=int(body.get('src_port',0)),
                         dst_port=int(body.get('dst_port',0)),
                         proto=body.get('proto','TCP'),
                         enabled=bool(body.get('enabled',True)), direction=body.get('direction','in'))
            except Exception as e:
                return self._json(400, {'error':'bad_rule','detail':str(e)})
            try:
                res = rules.ruleset.add(r)
            except ValueError as exc:
                return self._json(400, {'error': str(exc)})
            self._json(409 if 'warning' in res else 201, res)
        elif self.path.startswith('/reload'):
            rules.load(); self._json(200, {'ok':True})
        else:
            self._json(404, {'error':'not_found'})

    def do_PATCH(self):
        if self.path.startswith('/rules/'):
            rid = int(self.path.split('/')[-1])
            ln = int(self.headers.get('Content-Length','0'))
            body = json.loads(self.rfile.read(ln) or b'{}')
            if set(body) != {'enabled'} or type(body['enabled']) is not bool:
                return self._json(400, {'error': 'expected boolean enabled'})
            ok = rules.ruleset.update(rid, body['enabled'])
            self._json(200 if ok else 404, {'ok':ok})
        else:
            self._json(404, {'error':'not_found'})

    def do_DELETE(self):
        if self.path.startswith('/rules/'):
            rid = int(self.path.split('/')[-1])
            rules.ruleset.remove(rid); self._json(200, {'ok':True})
        else:
            self._json(404, {'error':'not_found'})

class RuleManager:
    def __init__(self, path):
        self.path = path
        self.ruleset = RuleSet([])
        self.load()

    def load(self):
        cfg = json.load(open(self.path,'r',encoding='utf-8'))
        global LOG_PATH
        LOG_PATH = cfg.get('logging',{}).get('path', LOG_PATH)
        base_rules = []
        for r in cfg.get('rules', []):
            base_rules.append(Rule(priority=r.get('priority',100), id=r.get('id',0), action=r.get('action','deny'),
                                   src_ip_cidr=r.get('src_ip_cidr','0.0.0.0/0'), dst_ip_cidr=r.get('dst_ip_cidr','0.0.0.0/0'),
                                   src_port=r.get('src_port',0), dst_port=r.get('dst_port',0), proto=r.get('proto','TCP'),
                                   enabled=r.get('enabled',True), direction=r.get('direction','in')))
        replacement = RuleSet()
        for rule in base_rules:
            if 'warning' in replacement.add(rule):
                raise ValueError('Conflicting configured rule')
        with LOCK:
            self.ruleset.rules = replacement.rules
            self.ruleset.next_id = replacement.next_id
        self.services = cfg.get('services', [])

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--config', default='config.json')
    args = ap.parse_args()
    global rules
    rules = RuleManager(args.config)

    # Start admin API
    admin = HTTPServer(( '127.0.0.1', 8081 ), Admin)
    threading.Thread(target=admin.serve_forever, daemon=True).start()

    # Start services
    threads = []
    for s in rules.services:
        if s.get('proto') == 'TCP':
            t = threading.Thread(target=tcp_proxy, args=(s['listen_host'], s['listen_port'], s['target_host'], s['target_port'], rules.ruleset), daemon=True)
        else:
            t = threading.Thread(target=udp_proxy, args=(s['listen_host'], s['listen_port'], s['target_host'], s['target_port'], rules.ruleset), daemon=True)
        t.start(); threads.append(t)

    print('Admin API http://127.0.0.1:8081  |  Services:', rules.services)
    [t.join() for t in threads]

if __name__ == '__main__':
    main()
