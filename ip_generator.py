# ip_generator.py - FULL VERSION FOR TRUE CONTINUOUS MODE
import random
import socket
import time
from queue import Queue
from threading import Thread
from config import Config

class IPGenerator:
    def __init__(self, cache_manager):
        self.cache_manager = cache_manager
        self.valid_ips = Queue()
        self.running = True
    
    def check_ip_valid(self, ip):
        """Cek validitas IP dengan timeout"""
        try:
            socket.gethostbyaddr(ip)
            return True
        except:
            return False
    
    def generate_ips_level1_full(self, base_ip):
        """
        LEVEL 1: Scan SEMUA 254 kemungkinan IP
        base_ip: 3 oktet + .1 (contoh: 157.7.44.1)
        Menghasilkan semua IP dari 1-254 (tidak pakai max_valid)
        """
        base_parts = base_ip.split('.')
        if len(base_parts) != 4:
            print("[!] Level 1: Need 4 octets (e.g., 157.7.44.1)")
            return
        
        base_three_octets = '.'.join(base_parts[:3]) + '.'
        valid_count = 0
        
        print(f"[*] LEVEL 1: Scanning ALL 254 IPs from {base_three_octets}[1-254]...")
        
        for last_octet in range(1, 255):
            ip = base_three_octets + str(last_octet)
            
            if self.check_ip_valid(ip):
                valid_count += 1
                yield ip
                print(f"[+] L1 Valid IP: {ip} ({valid_count}/254)")
            
            # Small delay to prevent overwhelming
            if last_octet % 50 == 0:
                time.sleep(0.5)
        
        print(f"[*] LEVEL 1 completed: {valid_count}/254 valid IPs found")
    
    def generate_ips_level2_explore(self, base_two_octets, max_valid=50):
        """
        LEVEL 2 EXPLORE: Mencari base 3 oktet baru
        base_two_octets: contoh "157.7."
        Mengacak oktet ke-3 dan ke-4 untuk mencari IP valid
        """
        valid_count = 0
        attempted = set()
        
        print(f"[*] LEVEL 2 (Explore): Mencari base baru dari {base_two_octets}[1-254].[1-254]...")
        
        while valid_count < max_valid:
            third_octet = random.randint(1, 254)
            fourth_octet = random.randint(1, 254)
            ip = base_two_octets + str(third_octet) + '.' + str(fourth_octet)
            
            ip_key = f"{third_octet}.{fourth_octet}"
            if ip_key in attempted:
                continue
            
            attempted.add(ip_key)
            
            if self.check_ip_valid(ip):
                valid_count += 1
                yield ip
                print(f"[+] L2 Explore IP: {ip} ({valid_count}/{max_valid})")
            
            if valid_count % 10 == 0 and valid_count > 0:
                time.sleep(0.1)
        
        print(f"[*] LEVEL 2 Explore completed: {valid_count}/{max_valid} valid IPs found")
    
    def generate_ips_level2_exploit_full(self, base_three_octets):
        """
        LEVEL 2 EXPLOIT: Scan SEMUA 254 kemungkinan dari base 3 oktet yang ditemukan
        base_three_octets: contoh "157.7.89."
        Menghasilkan semua IP dari 1-254
        """
        valid_count = 0
        
        print(f"[*] LEVEL 2 (Exploit): Scanning ALL 254 IPs from {base_three_octets}[1-254]...")
        
        for last_octet in range(1, 255):
            ip = base_three_octets + str(last_octet)
            
            if self.check_ip_valid(ip):
                valid_count += 1
                yield ip
                print(f"[+] L2 Exploit IP: {ip} ({valid_count}/254)")
            
            if last_octet % 50 == 0:
                time.sleep(0.5)
        
        print(f"[*] LEVEL 2 Exploit completed: {valid_count}/254 valid IPs found from {base_three_octets}")
    
    # Legacy methods untuk backward compatibility
    def generate_ips(self, base_ip, max_valid=None):
        """Legacy method"""
        return self.generate_ips_level1_full(base_ip)
    
    def stream_ips(self, base_ip, callback, max_valid=None):
        """Stream IP dan proses dengan callback"""
        for ip in self.generate_ips_level1_full(base_ip):
            if not self.cache_manager.is_ip_processed(ip):
                callback(ip)
            else:
                print(f"[↺] Skipping cached IP: {ip}")