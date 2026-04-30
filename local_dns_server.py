#!/usr/bin/env python3
import socket
import struct
import threading
from dnslib import DNSRecord, DNSHeader, RR, QTYPE, A, CNAME, SOA, NS, MX, TXT, AAAA
from dnslib import DNSQuestion, dns, QTYPE as QT
import sys
import traceback


class ZoneRecord:
    def __init__(self, name, rtype, ttl, rdata):
        self.name = name
        self.rtype = rtype
        self.ttl = ttl
        self.rdata = rdata


class TestZone:
    def __init__(self, domain="test.local"):
        self.domain = domain
        self.records = []
        self._setup_records()
    
    def _setup_records(self):
        domain = self.domain
        
        self.records.append(ZoneRecord("@", "SOA", 3600, 
            f"ns1.{domain}. admin.{domain}. 2026043001 3600 1800 604800 86400"))
        
        self.records.append(ZoneRecord("@", "NS", 3600, f"ns1.{domain}."))
        self.records.append(ZoneRecord("@", "NS", 3600, f"ns2.{domain}."))
        
        self.records.append(ZoneRecord("@", "A", 3600, "127.0.0.1"))
        self.records.append(ZoneRecord("@", "MX", 3600, "10 mail." + domain + "."))
        
        self.records.append(ZoneRecord("ns1", "A", 3600, "127.0.0.1"))
        self.records.append(ZoneRecord("ns2", "A", 3600, "127.0.0.2"))
        
        self.records.append(ZoneRecord("www", "A", 3600, "192.168.1.10"))
        self.records.append(ZoneRecord("www", "A", 3600, "192.168.1.11"))
        
        self.records.append(ZoneRecord("mail", "A", 3600, "192.168.1.20"))
        self.records.append(ZoneRecord("smtp", "CNAME", 3600, "mail." + domain + "."))
        self.records.append(ZoneRecord("imap", "CNAME", 3600, "mail." + domain + "."))
        
        self.records.append(ZoneRecord("api", "A", 3600, "192.168.1.30"))
        self.records.append(ZoneRecord("api-v1", "CNAME", 3600, "api." + domain + "."))
        self.records.append(ZoneRecord("api-v2", "CNAME", 3600, "api." + domain + "."))
        
        self.records.append(ZoneRecord("dev", "A", 3600, "192.168.1.40"))
        self.records.append(ZoneRecord("staging", "A", 3600, "192.168.1.41"))
        self.records.append(ZoneRecord("test", "A", 3600, "192.168.1.42"))
        self.records.append(ZoneRecord("prod", "A", 3600, "192.168.1.43"))
        
        self.records.append(ZoneRecord("admin", "A", 3600, "192.168.1.50"))
        self.records.append(ZoneRecord("panel", "CNAME", 3600, "admin." + domain + "."))
        self.records.append(ZoneRecord("dashboard", "CNAME", 3600, "admin." + domain + "."))
        
        self.records.append(ZoneRecord("blog", "A", 3600, "192.168.1.60"))
        self.records.append(ZoneRecord("shop", "A", 3600, "192.168.1.61"))
        self.records.append(ZoneRecord("store", "CNAME", 3600, "shop." + domain + "."))
        
        self.records.append(ZoneRecord("db", "A", 3600, "192.168.1.70"))
        self.records.append(ZoneRecord("db-master", "CNAME", 3600, "db." + domain + "."))
        self.records.append(ZoneRecord("db-slave", "A", 3600, "192.168.1.71"))
        
        self.records.append(ZoneRecord("cache", "A", 3600, "192.168.1.80"))
        self.records.append(ZoneRecord("redis", "CNAME", 3600, "cache." + domain + "."))
        self.records.append(ZoneRecord("memcached", "A", 3600, "192.168.1.81"))
        
        self.records.append(ZoneRecord("monitor", "A", 3600, "192.168.1.90"))
        self.records.append(ZoneRecord("prometheus", "CNAME", 3600, "monitor." + domain + "."))
        self.records.append(ZoneRecord("grafana", "A", 3600, "192.168.1.91"))
        
        self.records.append(ZoneRecord("cdn", "A", 3600, "192.168.1.100"))
        self.records.append(ZoneRecord("static", "CNAME", 3600, "cdn." + domain + "."))
        self.records.append(ZoneRecord("assets", "CNAME", 3600, "cdn." + domain + "."))
        
        self.records.append(ZoneRecord("git", "A", 3600, "192.168.1.120"))
        self.records.append(ZoneRecord("ci", "CNAME", 3600, "git." + domain + "."))
        self.records.append(ZoneRecord("jenkins", "A", 3600, "192.168.1.121"))
        
        self.records.append(ZoneRecord("auth", "A", 3600, "192.168.1.130"))
        self.records.append(ZoneRecord("ldap", "CNAME", 3600, "auth." + domain + "."))
        self.records.append(ZoneRecord("oauth", "CNAME", 3600, "auth." + domain + "."))
        
        self.records.append(ZoneRecord("files", "A", 3600, "192.168.1.140"))
        self.records.append(ZoneRecord("upload", "CNAME", 3600, "files." + domain + "."))
        self.records.append(ZoneRecord("download", "CNAME", 3600, "files." + domain + "."))
        
        self.records.append(ZoneRecord("internal", "A", 3600, "192.168.1.160"))
        self.records.append(ZoneRecord("private", "CNAME", 3600, "internal." + domain + "."))
        self.records.append(ZoneRecord("intranet", "CNAME", 3600, "internal." + domain + "."))
        
        self.records.append(ZoneRecord("app1", "A", 3600, "192.168.1.200"))
        self.records.append(ZoneRecord("app2", "A", 3600, "192.168.1.201"))
        self.records.append(ZoneRecord("app3", "A", 3600, "192.168.1.202"))
        
        self.records.append(ZoneRecord("web1", "A", 3600, "192.168.1.210"))
        self.records.append(ZoneRecord("web2", "A", 3600, "192.168.1.211"))
        self.records.append(ZoneRecord("web3", "A", 3600, "192.168.1.212"))
        
        self.records.append(ZoneRecord("lb1", "A", 3600, "192.168.1.220"))
        self.records.append(ZoneRecord("lb2", "A", 3600, "192.168.1.221"))
        self.records.append(ZoneRecord("ha", "CNAME", 3600, "lb1." + domain + "."))
        
        self.records.append(ZoneRecord("elastic", "A", 3600, "192.168.1.230"))
        self.records.append(ZoneRecord("es", "CNAME", 3600, "elastic." + domain + "."))
        self.records.append(ZoneRecord("kibana", "A", 3600, "192.168.1.231"))
        
        self.records.append(ZoneRecord("kafka", "A", 3600, "192.168.1.240"))
        self.records.append(ZoneRecord("rabbit", "A", 3600, "192.168.1.241"))
        self.records.append(ZoneRecord("mq", "CNAME", 3600, "rabbit." + domain + "."))
        
        self.records.append(ZoneRecord("nexus", "A", 3600, "192.168.1.250"))
        self.records.append(ZoneRecord("registry", "CNAME", 3600, "nexus." + domain + "."))
        self.records.append(ZoneRecord("artifactory", "CNAME", 3600, "nexus." + domain + "."))
        
        self.records.append(ZoneRecord("docs", "A", 3600, "192.168.1.260"))
        self.records.append(ZoneRecord("wiki", "CNAME", 3600, "docs." + domain + "."))
        self.records.append(ZoneRecord("kb", "CNAME", 3600, "docs." + domain + "."))
        
        self.records.append(ZoneRecord("status", "A", 3600, "192.168.1.270"))
        self.records.append(ZoneRecord("health", "CNAME", 3600, "status." + domain + "."))
        self.records.append(ZoneRecord("metrics", "CNAME", 3600, "status." + domain + "."))
        
        self.records.append(ZoneRecord("partner", "A", 3600, "192.168.1.280"))
        self.records.append(ZoneRecord("vendor", "CNAME", 3600, "partner." + domain + "."))
        self.records.append(ZoneRecord("supplier", "CNAME", 3600, "partner." + domain + "."))
        
        self.records.append(ZoneRecord("customer", "A", 3600, "192.168.1.290"))
        self.records.append(ZoneRecord("client", "CNAME", 3600, "customer." + domain + "."))
        self.records.append(ZoneRecord("user", "CNAME", 3600, "customer." + domain + "."))
    
    def get_all_records(self):
        return self.records
    
    def _normalize_name(self, name):
        name = name.rstrip('.')
        if name.endswith(self.domain):
            name = name[:-len(self.domain)-1]
        if name == '':
            name = '@'
        return name.lower()
    
    def query(self, qname, qtype):
        qname = str(qname)
        qname = self._normalize_name(qname)
        
        results = []
        
        for record in self.records:
            record_name = record.name.lower()
            
            if qname == '@':
                if record_name != '@':
                    continue
            else:
                if record_name != qname:
                    continue
            
            if qtype == 'A' and record.rtype == 'A':
                results.append(record)
            elif qtype == 'CNAME' and record.rtype == 'CNAME':
                results.append(record)
            elif qtype == 'NS' and record.rtype == 'NS':
                results.append(record)
            elif qtype == 'SOA' and record.rtype == 'SOA':
                results.append(record)
            elif qtype == 'MX' and record.rtype == 'MX':
                results.append(record)
            elif qtype == 'ANY':
                results.append(record)
        
        return results


class DNSServer:
    def __init__(self, zone: TestZone, port: int = 53, address: str = '0.0.0.0'):
        self.zone = zone
        self.port = port
        self.address = address
        self.running = False
        self.udp_socket = None
        self.tcp_socket = None
        self.print_lock = threading.Lock()
    
    def _print(self, message: str):
        with self.print_lock:
            print(message)
    
    def start(self):
        self._print(f"[*] 启动DNS服务器 on {self.address}:{self.port} (UDP + TCP)")
        self._print(f"[*] 测试区域: {self.zone.domain}")
        self._print(f"[!] 注意: 此服务器故意开放AXFR区域传输，用于测试目的!")
        self._print(f"[*] 按 Ctrl+C 停止服务器\n")
        
        self.udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.udp_socket.bind((self.address, self.port))
        
        self.tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp_socket.bind((self.address, self.port))
        self.tcp_socket.listen(5)
        
        self.running = True
        
        udp_thread = threading.Thread(target=self._udp_listener, daemon=True)
        tcp_thread = threading.Thread(target=self._tcp_listener, daemon=True)
        
        udp_thread.start()
        tcp_thread.start()
        
        try:
            while self.running:
                import time
                time.sleep(0.5)
        except KeyboardInterrupt:
            self._print("\n[*] 正在停止DNS服务器...")
            self.running = False
        
        if self.udp_socket:
            self.udp_socket.close()
        if self.tcp_socket:
            self.tcp_socket.close()
        
        self._print("[*] DNS服务器已停止")
    
    def _udp_listener(self):
        self._print("[*] UDP监听器已启动")
        while self.running:
            try:
                self.udp_socket.settimeout(1.0)
                try:
                    data, addr = self.udp_socket.recvfrom(512)
                    threading.Thread(target=self._handle_udp_request, args=(data, addr), daemon=True).start()
                except socket.timeout:
                    continue
            except Exception as e:
                if self.running:
                    self._print(f"[!] UDP监听器错误: {type(e).__name__}: {e}")
                    traceback.print_exc()
    
    def _tcp_listener(self):
        self._print("[*] TCP监听器已启动 (用于AXFR)")
        while self.running:
            try:
                self.tcp_socket.settimeout(1.0)
                try:
                    conn, addr = self.tcp_socket.accept()
                    threading.Thread(target=self._handle_tcp_connection, args=(conn, addr), daemon=True).start()
                except socket.timeout:
                    continue
            except Exception as e:
                if self.running:
                    self._print(f"[!] TCP监听器错误: {type(e).__name__}: {e}")
                    traceback.print_exc()
    
    def _build_rr(self, record: ZoneRecord, domain: str):
        name_str = record.name
        if name_str == '@':
            name_str = domain
        else:
            name_str = f"{name_str}.{domain}"
        
        if not name_str.endswith('.'):
            name_str += '.'
        
        if record.rtype == 'A':
            return RR(
                rname=dns.DNSLabel(name_str),
                rtype=QT.A,
                rclass=1,
                ttl=record.ttl,
                rdata=A(record.rdata)
            )
        elif record.rtype == 'CNAME':
            cname_target = record.rdata
            if not cname_target.endswith('.'):
                cname_target += '.'
            return RR(
                rname=dns.DNSLabel(name_str),
                rtype=QT.CNAME,
                rclass=1,
                ttl=record.ttl,
                rdata=CNAME(cname_target)
            )
        elif record.rtype == 'NS':
            ns_target = record.rdata
            if not ns_target.endswith('.'):
                ns_target += '.'
            return RR(
                rname=dns.DNSLabel(name_str),
                rtype=QT.NS,
                rclass=1,
                ttl=record.ttl,
                rdata=NS(ns_target)
            )
        elif record.rtype == 'MX':
            parts = record.rdata.split()
            preference = int(parts[0])
            exchange = parts[1]
            if not exchange.endswith('.'):
                exchange += '.'
            return RR(
                rname=dns.DNSLabel(name_str),
                rtype=QT.MX,
                rclass=1,
                ttl=record.ttl,
                rdata=MX(exchange, preference)
            )
        elif record.rtype == 'SOA':
            soa_parts = record.rdata.split()
            mname = soa_parts[0]
            rname = soa_parts[1]
            serial = int(soa_parts[2])
            refresh = int(soa_parts[3])
            retry = int(soa_parts[4])
            expire = int(soa_parts[5])
            minimum = int(soa_parts[6])
            
            if not mname.endswith('.'):
                mname += '.'
            if not rname.endswith('.'):
                rname += '.'
            
            return RR(
                rname=dns.DNSLabel(name_str),
                rtype=QT.SOA,
                rclass=1,
                ttl=record.ttl,
                rdata=SOA(mname, rname, serial, refresh, retry, expire, minimum)
            )
        return None
    
    def _handle_udp_request(self, data, addr):
        try:
            request = DNSRecord.parse(data)
            qname = request.q.qname
            qtype = QTYPE[request.q.qtype]
            
            client_ip, client_port = addr
            qname_str = str(qname)
            
            self._print(f"[UDP] {client_ip}:{client_port} -> {qtype} {qname_str}")
            
            if qtype == 'AXFR':
                self._print(f"    [!] AXFR请求通过UDP收到，AXFR应使用TCP，返回响应但推荐使用TCP")
                response = self._build_axfr_response_single(request)
                if response:
                    response_data = response.pack()
                    if len(response_data) <= 512:
                        self.udp_socket.sendto(response_data, addr)
                    else:
                        response = DNSRecord(
                            DNSHeader(id=request.header.id, qr=1, aa=1, tc=1, rcode=0),
                            q=request.q
                        )
                        self.udp_socket.sendto(response.pack(), addr)
                        self._print(f"    [!] 响应超过512字节，设置TC截断位，客户端应使用TCP重试")
                return
            
            response = self._build_standard_response(request, qname_str, qtype)
            self.udp_socket.sendto(response.pack(), addr)
            
        except Exception as e:
            self._print(f"[ERROR] UDP处理请求时出错: {type(e).__name__}: {e}")
            traceback.print_exc()
    
    def _handle_tcp_connection(self, conn, addr):
        client_ip, client_port = addr
        conn.settimeout(30.0)
        
        try:
            length_data = b''
            while len(length_data) < 2:
                chunk = conn.recv(2 - len(length_data))
                if not chunk:
                    conn.close()
                    return
                length_data += chunk
            
            length = struct.unpack('>H', length_data)[0]
            
            data = b''
            while len(data) < length:
                chunk = conn.recv(length - len(data))
                if not chunk:
                    conn.close()
                    return
                data += chunk
            
            request = DNSRecord.parse(data)
            qname = request.q.qname
            qtype = QTYPE[request.q.qtype]
            qname_str = str(qname)
            
            self._print(f"[TCP] {client_ip}:{client_port} -> {qtype} {qname_str}")
            
            if qtype == 'AXFR':
                self._handle_tcp_axfr(conn, request, addr)
                return
            
            response = self._build_standard_response(request, qname_str, qtype)
            response_data = response.pack()
            tcp_response = struct.pack('>H', len(response_data)) + response_data
            conn.sendall(tcp_response)
            
        except socket.timeout:
            self._print(f"[!] TCP连接超时: {client_ip}:{client_port}")
        except Exception as e:
            self._print(f"[ERROR] TCP处理连接时出错: {type(e).__name__}: {e}")
            traceback.print_exc()
        finally:
            conn.close()
    
    def _build_standard_response(self, request, qname_str, qtype):
        response = DNSRecord(
            DNSHeader(id=request.header.id, qr=1, aa=1, ra=1),
            q=request.q
        )
        
        records = self.zone.query(qname_str, qtype)
        
        if not records and qtype != 'ANY' and qtype != 'CNAME':
            records = self.zone.query(qname_str, 'CNAME')
        
        for record in records:
            rr = self._build_rr(record, self.zone.domain)
            if rr:
                response.add_answer(rr)
        
        return response
    
    def _build_axfr_response_single(self, request):
        qname = str(request.q.qname)
        domain = self.zone.domain
        
        if not (qname == domain + '.' or qname == domain):
            self._print(f"    [-] AXFR拒绝: 区域不存在")
            return DNSRecord(
                DNSHeader(id=request.header.id, qr=1, aa=1, rcode=3),
                q=request.q
            )
        
        response = DNSRecord(
            DNSHeader(id=request.header.id, qr=1, aa=1),
            q=request.q
        )
        
        all_records = self.zone.get_all_records()
        
        soa_record = None
        for record in all_records:
            if record.rtype == 'SOA' and record.name == '@':
                soa_record = record
                break
        
        if soa_record:
            rr = self._build_rr(soa_record, domain)
            if rr:
                response.add_answer(rr)
        
        for record in all_records:
            if record.rtype == 'SOA':
                continue
            rr = self._build_rr(record, domain)
            if rr:
                response.add_answer(rr)
        
        if soa_record:
            rr = self._build_rr(soa_record, domain)
            if rr:
                response.add_answer(rr)
        
        return response
    
    def _handle_tcp_axfr(self, conn, request, addr):
        client_ip, client_port = addr
        qname = str(request.q.qname)
        
        self._print(f"[!] AXFR请求(TCP)来自 {client_ip}:{client_port} -> {qname}")
        
        domain = self.zone.domain
        if not (qname == domain + '.' or qname == domain):
            self._print(f"    [-] AXFR拒绝: 区域不存在")
            response = DNSRecord(
                DNSHeader(id=request.header.id, qr=1, aa=1, rcode=3),
                q=request.q
            )
            response_data = response.pack()
            tcp_response = struct.pack('>H', len(response_data)) + response_data
            conn.sendall(tcp_response)
            return
        
        self._print(f"    [+] AXFR允许: 正在传输区域 {domain}")
        
        all_records = self.zone.get_all_records()
        
        axfr_records = []
        
        soa_record = None
        for record in all_records:
            if record.rtype == 'SOA' and record.name == '@':
                soa_record = record
                break
        
        if soa_record:
            axfr_records.append(soa_record)
        
        for record in all_records:
            if record.rtype == 'SOA':
                continue
            axfr_records.append(record)
        
        if soa_record:
            axfr_records.append(soa_record)
        
        total_records = 0
        
        for record in axfr_records:
            try:
                response = DNSRecord(
                    DNSHeader(id=request.header.id, qr=1, aa=1),
                    q=request.q
                )
                
                rr = self._build_rr(record, domain)
                if rr:
                    response.add_answer(rr)
                
                response_data = response.pack()
                
                tcp_packet = struct.pack('>H', len(response_data)) + response_data
                
                conn.sendall(tcp_packet)
                total_records += 1
                
            except Exception as e:
                self._print(f"    [ERROR] AXFR发送记录时出错: {type(e).__name__}: {e}")
                traceback.print_exc()
                break
        
        self._print(f"    [+] AXFR传输完成: 共 {total_records} 条记录")


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='本地测试DNS服务器 (故意开放AXFR)')
    parser.add_argument('-p', '--port', type=int, default=53, help='DNS端口 (默认: 53)')
    parser.add_argument('-a', '--address', default='0.0.0.0', help='绑定地址 (默认: 0.0.0.0)')
    parser.add_argument('-d', '--domain', default='test.local', help='测试区域域名 (默认: test.local)')
    
    args = parser.parse_args()
    
    zone = TestZone(domain=args.domain)
    server = DNSServer(zone=zone, port=args.port, address=args.address)
    
    try:
        server.start()
    except KeyboardInterrupt:
        print("\n[*] 用户中断")


if __name__ == '__main__':
    main()
