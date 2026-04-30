#!/usr/bin/env python3
import argparse
import dns.resolver
import dns.zone
import dns.query
import concurrent.futures
import sys
from typing import List, Dict, Any, Optional


class DNSCollector:
    def __init__(self, domain: str, wordlist_path: str, max_workers: int = 20, dns_server: Optional[str] = None):
        self.domain = domain
        self.wordlist_path = wordlist_path
        self.max_workers = max_workers
        self.dns_server = dns_server
        self.resolver = dns.resolver.Resolver()
        
        if dns_server:
            self.resolver.nameservers = [dns_server]
        
        self.discovered_subdomains: List[Dict[str, Any]] = []
        self.ns_servers: List[str] = []
        self.successful_axfr: List[Dict[str, Any]] = []

    def load_wordlist(self) -> List[str]:
        try:
            with open(self.wordlist_path, 'r', encoding='utf-8') as f:
                return [line.strip().lower() for line in f if line.strip() and not line.startswith('#')]
        except Exception as e:
            print(f"[-] 无法加载字典文件: {e}")
            sys.exit(1)

    def query_record(self, fqdn: str, record_type: str) -> Optional[List[str]]:
        try:
            answers = self.resolver.resolve(fqdn, record_type, lifetime=5.0)
            return [str(rdata) for rdata in answers]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers,
                dns.exception.Timeout, dns.resolver.YXDOMAIN):
            return None
        except Exception as e:
            return None

    def enumerate_subdomain(self, subdomain: str) -> Optional[Dict[str, Any]]:
        fqdn = f"{subdomain}.{self.domain}"
        result = {'subdomain': subdomain, 'fqdn': fqdn, 'a_records': [], 'cname_records': []}
        
        cname = self.query_record(fqdn, 'CNAME')
        if cname:
            result['cname_records'] = cname
        
        a_records = self.query_record(fqdn, 'A')
        if a_records:
            result['a_records'] = a_records
        
        if result['a_records'] or result['cname_records']:
            return result
        return None

    def enumerate_subdomains(self) -> List[Dict[str, Any]]:
        print(f"[*] 开始枚举子域名: {self.domain}")
        wordlist = self.load_wordlist()
        print(f"[*] 加载了 {len(wordlist)} 个子域名")
        
        total = len(wordlist)
        discovered = []
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self.enumerate_subdomain, word): word for word in wordlist}
            
            for idx, future in enumerate(concurrent.futures.as_completed(futures), 1):
                try:
                    result = future.result()
                    if result:
                        discovered.append(result)
                        print(f"[+] 发现: {result['fqdn']}")
                        if result['a_records']:
                            print(f"    A记录: {', '.join(result['a_records'])}")
                        if result['cname_records']:
                            print(f"    CNAME记录: {', '.join(result['cname_records'])}")
                except Exception as e:
                    pass
        
        self.discovered_subdomains = discovered
        print(f"\n[*] 子域名枚举完成，共发现 {len(discovered)} 个子域名")
        return discovered

    def get_ns_servers(self) -> List[str]:
        print(f"\n[*] 查询 {self.domain} 的NS服务器...")
        ns_records = self.query_record(self.domain, 'NS')
        
        if ns_records:
            self.ns_servers = [ns.rstrip('.') for ns in ns_records]
            print(f"[+] 发现NS服务器: {', '.join(self.ns_servers)}")
        else:
            print("[-] 未找到NS服务器")
        
        return self.ns_servers

    def attempt_axfr(self, ns_server: str) -> Optional[Dict[str, Any]]:
        try:
            print(f"[*] 尝试对 {ns_server} 进行AXFR区域传输...")
            
            zone = dns.zone.from_xfr(dns.query.xfr(ns_server, self.domain, timeout=10.0))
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
                'domain': self.domain,
                'records': records
            }
            
            self.successful_axfr.append(result)
            return result
            
        except dns.exception.FormError:
            print(f"[-] {ns_server} 拒绝区域传输")
        except dns.exception.Timeout:
            print(f"[-] {ns_server} 连接超时")
        except Exception as e:
            print(f"[-] {ns_server} AXFR失败: {type(e).__name__}: {e}")
        
        return None

    def check_zone_transfer(self) -> List[Dict[str, Any]]:
        if not self.ns_servers:
            self.get_ns_servers()
        
        if not self.ns_servers:
            print("[-] 没有可用的NS服务器进行AXFR测试")
            return []
        
        print(f"\n[*] 开始测试 {len(self.ns_servers)} 个NS服务器的区域传输漏洞...")
        
        for ns in self.ns_servers:
            self.attempt_axfr(ns)
        
        if self.successful_axfr:
            print(f"\n[+] 成功获取 {len(self.successful_axfr)} 个区域传输结果！")
            for result in self.successful_axfr:
                print(f"\n{'='*60}")
                print(f"区域传输结果 - NS: {result['ns_server']}")
                print(f"{'='*60}")
                print(f"{'NAME':<30} {'TYPE':<8} {'TTL':<8} {'RDATA'}")
                print(f"{'-'*80}")
                for record in result['records']:
                    name = record['name']
                    if name == '@':
                        name = self.domain
                    else:
                        name = f"{name}.{self.domain}"
                    print(f"{name:<30} {record['type']:<8} {record['ttl']:<8} {record['rdata']}")
        else:
            print("\n[-] 所有NS服务器都拒绝区域传输")
        
        return self.successful_axfr

    def run(self):
        print("="*60)
        print("DNS信息收集与区域传输检测工具")
        print("="*60)
        print(f"目标域名: {self.domain}")
        print(f"字典文件: {self.wordlist_path}")
        if self.dns_server:
            print(f"指定DNS服务器: {self.dns_server}")
        print("="*60 + "\n")
        
        self.enumerate_subdomains()
        self.get_ns_servers()
        self.check_zone_transfer()
        
        print("\n" + "="*60)
        print("扫描完成")
        print("="*60)
        print(f"发现子域名: {len(self.discovered_subdomains)}")
        print(f"发现NS服务器: {len(self.ns_servers)}")
        print(f"成功区域传输: {len(self.successful_axfr)}")


def main():
    parser = argparse.ArgumentParser(description='DNS信息收集与区域传输检测工具')
    parser.add_argument('-d', '--domain', required=True, help='目标主域名')
    parser.add_argument('-w', '--wordlist', required=True, help='子域名字典文件路径')
    parser.add_argument('-t', '--threads', type=int, default=20, help='并发线程数 (默认: 20)')
    parser.add_argument('--dns', help='指定DNS服务器地址 (可选)')
    parser.add_argument('--no-enum', action='store_true', help='跳过子域名枚举，只测试AXFR')
    parser.add_argument('--no-axfr', action='store_true', help='跳过AXFR测试，只枚举子域名')
    
    args = parser.parse_args()
    
    collector = DNSCollector(
        domain=args.domain,
        wordlist_path=args.wordlist,
        max_workers=args.threads,
        dns_server=args.dns
    )
    
    print("="*60)
    print("DNS信息收集与区域传输检测工具")
    print("="*60)
    print(f"目标域名: {args.domain}")
    print(f"字典文件: {args.wordlist}")
    if args.dns:
        print(f"指定DNS服务器: {args.dns}")
    print("="*60 + "\n")
    
    if not args.no_enum:
        collector.enumerate_subdomains()
    
    if not args.no_axfr:
        collector.get_ns_servers()
        collector.check_zone_transfer()
    
    print("\n" + "="*60)
    print("扫描完成")
    print("="*60)
    print(f"发现子域名: {len(collector.discovered_subdomains)}")
    print(f"发现NS服务器: {len(collector.ns_servers)}")
    print(f"成功区域传输: {len(collector.successful_axfr)}")


if __name__ == '__main__':
    main()
