#!/usr/bin/env python3
import argparse
import dns.resolver
import dns.zone
import dns.query
import dns.rdatatype
import concurrent.futures
import threading
import sys
import os
from datetime import datetime
from typing import List, Dict, Any, Optional, Set


class DNSCollector:
    def __init__(self, domain: str, wordlist_path: str, max_workers: int = 20, 
                 dns_server: Optional[str] = None, output_dir: str = '.'):
        self.domain = domain
        self.wordlist_path = wordlist_path
        self.max_workers = max_workers
        self.dns_server = dns_server
        self.output_dir = output_dir
        
        self.resolver = dns.resolver.Resolver()
        self.resolver.lifetime = 5.0
        
        if dns_server:
            self.resolver.nameservers = [dns_server]
        
        self.discovered_subdomains: List[Dict[str, Any]] = []
        self.ns_servers: List[str] = []
        self.ns_ips: Dict[str, List[str]] = {}
        self.successful_axfr: List[Dict[str, Any]] = []
        
        self.print_lock = threading.Lock()
        self.subdomains_lock = threading.Lock()
        self.followed_cnames: Set[str] = set()
        self.follow_lock = threading.Lock()

    def _print(self, message: str):
        with self.print_lock:
            print(message)

    def load_wordlist(self) -> List[str]:
        try:
            with open(self.wordlist_path, 'r', encoding='utf-8') as f:
                return [line.strip().lower() for line in f if line.strip() and not line.startswith('#')]
        except FileNotFoundError as e:
            self._print(f"[-] 字典文件不存在: {self.wordlist_path}")
            sys.exit(1)
        except PermissionError as e:
            self._print(f"[-] 无权限读取字典文件: {e}")
            sys.exit(1)
        except Exception as e:
            self._print(f"[-] 无法加载字典文件: {type(e).__name__}: {e}")
            sys.exit(1)

    def query_record(self, fqdn: str, record_type: str) -> Optional[List[str]]:
        try:
            answers = self.resolver.resolve(fqdn, record_type)
            return [str(rdata) for rdata in answers]
        except dns.resolver.NXDOMAIN:
            return None
        except dns.resolver.NoAnswer:
            return None
        except dns.resolver.NoNameservers as e:
            return None
        except dns.exception.Timeout:
            return None
        except dns.resolver.YXDOMAIN:
            return None
        except dns.resolver.NoMetaqueries:
            return None
        except Exception as e:
            return None

    def resolve_cname_chain(self, cname_target: str) -> List[str]:
        resolved_ips = []
        visited = set()
        current = cname_target.rstrip('.')
        
        while current:
            if current in visited:
                break
            visited.add(current)
            
            with self.follow_lock:
                if current in self.followed_cnames:
                    return []
                self.followed_cnames.add(current)
            
            a_records = self.query_record(current, 'A')
            if a_records:
                resolved_ips.extend(a_records)
                break
            
            cname_records = self.query_record(current, 'CNAME')
            if cname_records:
                current = cname_records[0].rstrip('.')
            else:
                break
        
        return resolved_ips

    def enumerate_subdomain(self, subdomain: str) -> Optional[Dict[str, Any]]:
        fqdn = f"{subdomain}.{self.domain}"
        result = {
            'subdomain': subdomain, 
            'fqdn': fqdn, 
            'a_records': [], 
            'cname_records': [],
            'resolved_ips': []
        }
        
        try:
            cname = self.query_record(fqdn, 'CNAME')
            if cname:
                result['cname_records'] = cname
                for cname_target in cname:
                    resolved = self.resolve_cname_chain(cname_target)
                    if resolved:
                        result['resolved_ips'].extend(resolved)
            
            a_records = self.query_record(fqdn, 'A')
            if a_records:
                result['a_records'] = a_records
            
            if result['a_records'] or result['cname_records']:
                with self.subdomains_lock:
                    self.discovered_subdomains.append(result)
                
                output_lines = [f"[+] 发现: {fqdn}"]
                if result['a_records']:
                    output_lines.append(f"    A记录: {', '.join(result['a_records'])}")
                if result['cname_records']:
                    output_lines.append(f"    CNAME记录: {', '.join(result['cname_records'])}")
                    if result['resolved_ips']:
                        output_lines.append(f"    CNAME解析到IP: {', '.join(result['resolved_ips'])}")
                
                self._print('\n'.join(output_lines))
                return result
                
        except Exception as e:
            self._print(f"[!] 枚举 {fqdn} 时发生异常: {type(e).__name__}: {e}")
        
        return None

    def enumerate_subdomains(self) -> List[Dict[str, Any]]:
        self._print(f"[*] 开始枚举子域名: {self.domain}")
        wordlist = self.load_wordlist()
        self._print(f"[*] 加载了 {len(wordlist)} 个子域名")
        self._print(f"[*] 使用 {self.max_workers} 个并发线程\n")
        
        discovered = []
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self.enumerate_subdomain, word): word for word in wordlist}
            
            for future in concurrent.futures.as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    self._print(f"[!] 线程执行异常: {type(e).__name__}: {e}")
        
        self._print(f"\n[*] 子域名枚举完成，共发现 {len(self.discovered_subdomains)} 个子域名")
        return self.discovered_subdomains

    def resolve_ns_to_ip(self, ns_name: str) -> List[str]:
        try:
            answers = self.resolver.resolve(ns_name, 'A')
            ips = [str(rdata) for rdata in answers]
            if ips:
                self._print(f"    [+] {ns_name} 解析到: {', '.join(ips)}")
            return ips
        except dns.resolver.NXDOMAIN:
            self._print(f"    [!] 警告: NS服务器 {ns_name} 不存在 (NXDOMAIN)")
        except dns.resolver.NoAnswer:
            self._print(f"    [!] 警告: NS服务器 {ns_name} 没有A记录")
        except dns.resolver.Timeout:
            self._print(f"    [!] 警告: 解析 {ns_name} 超时")
        except dns.resolver.NoNameservers:
            self._print(f"    [!] 警告: 无法解析 {ns_name}，无可用DNS服务器")
        except Exception as e:
            self._print(f"    [!] 警告: 解析 {ns_name} 时出错: {type(e).__name__}: {e}")
        return []

    def get_ns_servers(self) -> List[str]:
        self._print(f"\n[*] 查询 {self.domain} 的NS服务器...")
        
        try:
            ns_records = self.query_record(self.domain, 'NS')
            
            if ns_records:
                self.ns_servers = [ns.rstrip('.') for ns in ns_records]
                self._print(f"[+] 发现NS服务器: {', '.join(self.ns_servers)}")
                
                self._print("\n[*] 解析NS服务器域名到IP...")
                for ns in self.ns_servers:
                    ips = self.resolve_ns_to_ip(ns)
                    self.ns_ips[ns] = ips
            else:
                self._print("[-] 未找到NS服务器")
                
        except Exception as e:
            self._print(f"[-] 查询NS服务器时出错: {type(e).__name__}: {e}")
        
        return self.ns_servers

    def attempt_axfr(self, ns_server: str, ns_ip: Optional[str] = None) -> Optional[Dict[str, Any]]:
        target = ns_ip if ns_ip else ns_server
        try:
            if ns_ip:
                self._print(f"[*] 尝试对 {ns_server} ({ns_ip}) 进行AXFR区域传输...")
            else:
                self._print(f"[*] 尝试对 {ns_server} 进行AXFR区域传输...")
            
            zone = dns.zone.from_xfr(
                dns.query.xfr(
                    target, 
                    self.domain, 
                    timeout=15.0,
                    port=53,
                    af=dns.inet.AF_INET
                )
            )
            
            records = []
            for name, node in zone.nodes.items():
                for rdata in node:
                    record = {
                        'name': str(name),
                        'type': dns.rdatatype.to_text(rdata.rdtype),
                        'ttl': node.ttl,
                        'rdata': str(rdata)
                    }
                    records.append(record)
            
            result = {
                'ns_server': ns_server,
                'ns_ip': ns_ip,
                'domain': self.domain,
                'records': records
            }
            
            with self.subdomains_lock:
                self.successful_axfr.append(result)
            
            return result
            
        except dns.exception.FormError:
            self._print(f"[-] {target} 拒绝区域传输 (FormError)")
        except dns.exception.Timeout:
            self._print(f"[-] {target} 连接超时")
        except dns.zone.NoSOA:
            self._print(f"[-] {target} 区域传输响应中没有SOA记录")
        except dns.zone.NoNS:
            self._print(f"[-] {target} 区域传输响应中没有NS记录")
        except ConnectionRefusedError:
            self._print(f"[-] {target}:53 连接被拒绝")
        except OSError as e:
            self._print(f"[-] {target} 网络错误: {type(e).__name__}: {e}")
        except Exception as e:
            self._print(f"[-] {target} AXFR失败: {type(e).__name__}: {e}")
        
        return None

    def check_zone_transfer(self) -> List[Dict[str, Any]]:
        if not self.ns_servers:
            self.get_ns_servers()
        
        if not self.ns_servers:
            self._print("[-] 没有可用的NS服务器进行AXFR测试")
            return []
        
        self._print(f"\n[*] 开始测试 {len(self.ns_servers)} 个NS服务器的区域传输漏洞...")
        
        for ns in self.ns_servers:
            ips = self.ns_ips.get(ns, [])
            
            if ips:
                for ip in ips:
                    self.attempt_axfr(ns, ip)
            else:
                self._print(f"\n[!] 尝试使用NS域名直接连接 {ns} (IP解析失败)...")
                self.attempt_axfr(ns, None)
        
        if self.successful_axfr:
            self._print(f"\n{'='*80}")
            self._print(f"[+] 成功获取 {len(self.successful_axfr)} 个区域传输结果！")
            self._print(f"{'='*80}")
            
            for idx, result in enumerate(self.successful_axfr, 1):
                ns_display = result['ns_server']
                if result.get('ns_ip'):
                    ns_display = f"{ns_display} ({result['ns_ip']})"
                
                self._print(f"\n区域传输结果 #{idx} - NS: {ns_display}")
                self._print(f"{'-'*80}")
                self._print(f"{'NAME':<35} {'TYPE':<8} {'TTL':<8} {'RDATA'}")
                self._print(f"{'-'*80}")
                
                for record in result['records']:
                    name = record['name']
                    if name == '@':
                        name = self.domain
                    else:
                        name = f"{name}.{self.domain}"
                    self._print(f"{name:<35} {record['type']:<8} {record['ttl']:<8} {record['rdata']}")
        else:
            self._print("\n[-] 所有NS服务器都拒绝区域传输")
        
        return self.successful_axfr

    def save_results(self):
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        base_filename = f"{self.domain}_{timestamp}"
        
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)
        
        if self.discovered_subdomains:
            subdomain_file = os.path.join(self.output_dir, f"{base_filename}_subdomains.txt")
            try:
                with open(subdomain_file, 'w', encoding='utf-8') as f:
                    f.write(f"# 子域名枚举结果\n")
                    f.write(f"# 目标域名: {self.domain}\n")
                    f.write(f"# 扫描时间: {datetime.now().isoformat()}\n")
                    f.write(f"# 共发现 {len(self.discovered_subdomains)} 个子域名\n")
                    f.write("="*80 + "\n\n")
                    
                    for result in sorted(self.discovered_subdomains, key=lambda x: x['fqdn']):
                        f.write(f"FQDN: {result['fqdn']}\n")
                        if result['a_records']:
                            f.write(f"  A记录: {', '.join(result['a_records'])}\n")
                        if result['cname_records']:
                            f.write(f"  CNAME记录: {', '.join(result['cname_records'])}\n")
                            if result.get('resolved_ips'):
                                f.write(f"  CNAME解析IP: {', '.join(result['resolved_ips'])}\n")
                        f.write("\n")
                        
                        f.write(f"{result['fqdn']}\n")
                        for ip in result['a_records']:
                            f.write(f"{ip}\n")
                        if result.get('resolved_ips'):
                            for ip in result['resolved_ips']:
                                f.write(f"{ip}\n")
                        f.write("\n")
                        
                self._print(f"\n[+] 子域名结果已保存到: {subdomain_file}")
            except Exception as e:
                self._print(f"[-] 保存子域名结果失败: {type(e).__name__}: {e}")
        
        if self.successful_axfr:
            axfr_file = os.path.join(self.output_dir, f"{base_filename}_axfr.txt")
            try:
                with open(axfr_file, 'w', encoding='utf-8') as f:
                    f.write(f"# DNS区域传输 (AXFR) 结果\n")
                    f.write(f"# 目标域名: {self.domain}\n")
                    f.write(f"# 扫描时间: {datetime.now().isoformat()}\n")
                    f.write(f"# 成功获取 {len(self.successful_axfr)} 个区域传输\n")
                    f.write("="*80 + "\n")
                    
                    for idx, result in enumerate(self.successful_axfr, 1):
                        ns_display = result['ns_server']
                        if result.get('ns_ip'):
                            ns_display = f"{ns_display} ({result['ns_ip']})"
                        
                        f.write(f"\n\n=== 区域传输 #{idx} - NS: {ns_display} ===\n")
                        f.write(f"域名: {result['domain']}\n")
                        f.write(f"记录数: {len(result['records'])}\n")
                        f.write("-"*80 + "\n")
                        f.write(f"{'NAME':<35} {'TYPE':<8} {'TTL':<8} {'RDATA'}\n")
                        f.write("-"*80 + "\n")
                        
                        for record in result['records']:
                            name = record['name']
                            if name == '@':
                                name = self.domain
                            else:
                                name = f"{name}.{self.domain}"
                            f.write(f"{name:<35} {record['type']:<8} {record['ttl']:<8} {record['rdata']}\n")
                        
                        f.write(f"\n\n;;; 区域文件格式 (BIND compatible)\n")
                        f.write(f"$ORIGIN {self.domain}.\n")
                        f.write(f"$TTL 3600\n\n")
                        
                        for record in result['records']:
                            name = record['name']
                            if name == '@':
                                name = ''
                            name_part = f"{name:<20}" if name else "@" + " " * 19
                            
                            rdata = record['rdata']
                            if record['type'] in ['CNAME', 'NS', 'MX', 'SOA']:
                                if not rdata.endswith('.'):
                                    parts = rdata.split()
                                    if len(parts) > 1:
                                        last = parts[-1]
                                        if not last.endswith('.'):
                                            parts[-1] = last + '.'
                                        rdata = ' '.join(parts)
                                    else:
                                        rdata = rdata + '.'
                            
                            f.write(f"{name_part} {record['ttl']:<6} IN {record['type']:<8} {rdata}\n")
                
                self._print(f"[+] AXFR结果已保存到: {axfr_file}")
            except Exception as e:
                self._print(f"[-] 保存AXFR结果失败: {type(e).__name__}: {e}")
        
        summary_file = os.path.join(self.output_dir, f"{base_filename}_summary.txt")
        try:
            with open(summary_file, 'w', encoding='utf-8') as f:
                f.write(f"==== DNS信息收集扫描摘要 ====\n\n")
                f.write(f"目标域名: {self.domain}\n")
                f.write(f"扫描时间: {datetime.now().isoformat()}\n")
                f.write(f"使用DNS服务器: {self.dns_server if self.dns_server else '系统默认'}\n\n")
                f.write(f"--- 统计 ---\n")
                f.write(f"发现子域名: {len(self.discovered_subdomains)}\n")
                f.write(f"发现NS服务器: {len(self.ns_servers)}\n")
                f.write(f"成功区域传输: {len(self.successful_axfr)}\n")
                
                if self.ns_servers:
                    f.write(f"\n--- NS服务器列表 ---\n")
                    for ns in self.ns_servers:
                        ips = self.ns_ips.get(ns, [])
                        if ips:
                            f.write(f"  {ns}: {', '.join(ips)}\n")
                        else:
                            f.write(f"  {ns}: [解析失败]\n")
                
                if self.discovered_subdomains:
                    f.write(f"\n--- 发现的子域名列表 ---\n")
                    for result in sorted(self.discovered_subdomains, key=lambda x: x['fqdn']):
                        f.write(f"  {result['fqdn']}\n")
                
                if self.successful_axfr:
                    f.write(f"\n--- 区域传输成功的NS ---\n")
                    for result in self.successful_axfr:
                        ns_display = result['ns_server']
                        if result.get('ns_ip'):
                            ns_display = f"{ns_display} ({result['ns_ip']})"
                        f.write(f"  {ns_display}: {len(result['records'])} 条记录\n")
            
            self._print(f"[+] 扫描摘要已保存到: {summary_file}")
        except Exception as e:
            self._print(f"[-] 保存扫描摘要失败: {type(e).__name__}: {e}")

    def run(self):
        self._print("="*80)
        self._print("DNS信息收集与区域传输检测工具")
        self._print("="*80)
        self._print(f"目标域名: {self.domain}")
        self._print(f"字典文件: {self.wordlist_path}")
        self._print(f"并发线程: {self.max_workers}")
        if self.dns_server:
            self._print(f"指定DNS服务器: {self.dns_server}")
        self._print("="*80 + "\n")
        
        self.enumerate_subdomains()
        self.get_ns_servers()
        self.check_zone_transfer()
        self.save_results()
        
        self._print("\n" + "="*80)
        self._print("扫描完成")
        self._print("="*80)
        self._print(f"发现子域名: {len(self.discovered_subdomains)}")
        self._print(f"发现NS服务器: {len(self.ns_servers)}")
        self._print(f"成功区域传输: {len(self.successful_axfr)}")


def main():
    parser = argparse.ArgumentParser(description='DNS信息收集与区域传输检测工具')
    parser.add_argument('-d', '--domain', required=True, help='目标主域名')
    parser.add_argument('-w', '--wordlist', required=True, help='子域名字典文件路径')
    parser.add_argument('-t', '--threads', type=int, default=20, help='并发线程数 (默认: 20)')
    parser.add_argument('--dns', help='指定DNS服务器地址 (可选)')
    parser.add_argument('--no-enum', action='store_true', help='跳过子域名枚举，只测试AXFR')
    parser.add_argument('--no-axfr', action='store_true', help='跳过AXFR测试，只枚举子域名')
    parser.add_argument('-o', '--output', default='.', help='结果输出目录 (默认: 当前目录)')
    parser.add_argument('--no-save', action='store_true', help='不保存结果到文件')
    
    args = parser.parse_args()
    
    collector = DNSCollector(
        domain=args.domain,
        wordlist_path=args.wordlist,
        max_workers=args.threads,
        dns_server=args.dns,
        output_dir=args.output
    )
    
    collector._print("="*80)
    collector._print("DNS信息收集与区域传输检测工具")
    collector._print("="*80)
    collector._print(f"目标域名: {args.domain}")
    collector._print(f"字典文件: {args.wordlist}")
    collector._print(f"并发线程: {args.threads}")
    if args.dns:
        collector._print(f"指定DNS服务器: {args.dns}")
    if args.no_enum:
        collector._print("[*] 跳过子域名枚举")
    if args.no_axfr:
        collector._print("[*] 跳过AXFR测试")
    collector._print("="*80 + "\n")
    
    if not args.no_enum:
        collector.enumerate_subdomains()
    
    if not args.no_axfr:
        collector.get_ns_servers()
        collector.check_zone_transfer()
    
    if not args.no_save:
        collector.save_results()
    
    collector._print("\n" + "="*80)
    collector._print("扫描完成")
    collector._print("="*80)
    collector._print(f"发现子域名: {len(collector.discovered_subdomains)}")
    collector._print(f"发现NS服务器: {len(collector.ns_servers)}")
    collector._print(f"成功区域传输: {len(collector.successful_axfr)}")


if __name__ == '__main__':
    main()
