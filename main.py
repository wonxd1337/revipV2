# main.py - FULL VERSION FOR TRUE CONTINUOUS MODE
import os
import sys
import signal
import atexit
import time
from config import Config
from proxy_manager import ProxyManager
from cache_manager import CacheManager
from scanner import MovableTypeScanner
from ip_generator import IPGenerator

class MovableTypeMassScanner:
    def __init__(self):
        self.proxy_manager = None
        self.cache_manager = None
        self.scanner = None
        self.running = True
        
        # Variabel untuk status bar dan counter
        self.skip_counter = 0
        self.total_ips_processed = 0
        self.total_mt = 0
        self.total_mtv4 = 0
        self.current_cycle = 0
        
        # State management untuk continuous mode
        self.scan_level = 1  # 1, 2
        self.scan_phase = None  # 'explore' atau 'exploit'
        self.current_base_three_octets = None  # Base untuk exploit mode
        
        # Setup signal handlers
        signal.signal(signal.SIGINT, self.signal_handler)
        signal.signal(signal.SIGTERM, self.signal_handler)
        
        # Register cleanup
        atexit.register(self.cleanup)
    
    def signal_handler(self, signum, frame):
        """Handle Ctrl+C"""
        print("\n\n[!] Received interrupt signal. Cleaning up...")
        self.running = False
        self.cleanup()
        sys.exit(0)
    
    def cleanup(self):
        """Bersihkan resources"""
        print("[*] Cleaning up resources...")
        
        if self.cache_manager:
            stats = self.cache_manager.get_stats()
            print(f"[*] Cache stats: {stats}")
        
        if self.proxy_manager:
            self.proxy_manager.print_stats()
        
        print("[✓] Cleanup completed")
    
    def print_header(self):
        """Tampilkan header"""
        print("""
    ╔════════════════════════════════════════════════════════════╗
    ║         Movable Type Mass Scanner v2.0 (Enterprise)        ║
    ║  - Auto Proxy Refresh (30 menit)                           ║
    ║  - SQLite Cache System                                     ║
    ║  - True Continuous Mode                                    ║
    ║  - Run for Days Without Issues                             ║
    ╚════════════════════════════════════════════════════════════╝
        """)
    
    def update_status_bar(self):
        """Update single-line status bar"""
        current_time = time.strftime("%H:%M")
        
        if self.scan_level == 1:
            mode = "L1"
        elif self.scan_phase == 'explore':
            mode = "L2-EXP"
        else:
            mode = "L2-EPT"
        
        status_text = f"\r[{current_time}] {mode} | IP: {self.total_ips_processed} | MT: {self.total_mt} | MTv4: {self.total_mtv4} | SKIP: {self.skip_counter}"
        sys.stdout.write(status_text.ljust(80))
        sys.stdout.flush()
    
    def increment_mt(self):
        self.total_mt += 1
        self.update_status_bar()
    
    def increment_mtv4(self):
        self.total_mtv4 += 1
        self.update_status_bar()
    
    def run(self):
        """Main execution"""
        self.print_header()
        
        # Inisialisasi komponen
        print("[*] Initializing components...")
        
        # Proxy Manager
        print("[*] Starting Proxy Manager...")
        self.proxy_manager = ProxyManager()
        
        # Cache Manager
        print("[*] Starting Cache Manager...")
        self.cache_manager = CacheManager()
        
        # Scanner (kirim referensi self untuk update counter)
        self.scanner = MovableTypeScanner(self.proxy_manager, self.cache_manager, self)
        
        # IP Generator
        self.ip_generator = IPGenerator(self.cache_manager)
        
        # Pilih metode
        print("\n" + "="*50)
        print("SELECT INPUT METHOD")
        print("="*50)
        print("1. Scan from IP list file")
        print("2. Scan with RNG IP (single batch)")
        print("3. True Continuous Scan (run forever)")
        print("4. Show statistics")
        
        choice = input("\nChoice (1-4): ").strip()
        
        if choice == '1':
            self.scan_from_file()
        elif choice == '2':
            self.scan_with_rng()
        elif choice == '3':
            self.continuous_scan()
        elif choice == '4':
            self.show_stats()
        else:
            print("[!] Invalid choice!")
    
    def scan_from_file(self):
        """Scan dari file"""
        filename = input("IP list file: ").strip()
        
        try:
            with open(filename, 'r') as f:
                ips = [line.strip() for line in f if line.strip()]
            
            print(f"[*] Loaded {len(ips)} IPs")
            
            from concurrent.futures import ThreadPoolExecutor, as_completed
            
            with ThreadPoolExecutor(max_workers=Config.MAX_THREADS_REVERSE) as executor:
                futures = []
                for ip in ips:
                    if not self.running:
                        break
                    
                    if not self.cache_manager.is_ip_processed(ip):
                        futures.append(executor.submit(self.scanner.process_ip, ip))
                    else:
                        print(f"[↺] Skipping cached IP: {ip}")
                
                for future in as_completed(futures):
                    if not self.running:
                        break
                    try:
                        future.result()
                    except Exception as e:
                        print(f"[-] Error: {e}")
                        
        except Exception as e:
            print(f"[!] Error: {e}")
    
    def scan_with_rng(self):
        """Scan dengan RNG IP (single batch)"""
        base_ip = input("Base IP (e.g., 157.7.44): ").strip()
        
        if base_ip.count('.') == 2:
            base_ip = base_ip + '.1'
        
        try:
            max_valid = input(f"Number of IPs (default {Config.MAX_VALID_RNG}): ").strip()
            if max_valid:
                max_valid = min(int(max_valid), Config.MAX_VALID_RNG_LIMIT)
            else:
                max_valid = Config.MAX_VALID_RNG
        except:
            max_valid = Config.MAX_VALID_RNG
        
        print(f"[*] Will generate up to {max_valid} valid IPs")
        
        self.ip_generator.stream_ips(
            base_ip, 
            self.scanner.process_ip,
            max_valid
        )
    
    def continuous_scan(self):
        """
        TRUE CONTINUOUS SCAN MODE - CORRECT LOGIC
        Level 1: Scan ALL 254 IPs dari 3 oktet base
        Level 2 Explore: Mencari base 3 oktet baru (acak X dan Y)
        Level 2 Exploit: Scan ALL 254 IPs dari base yang ditemukan
        Tools akan berjalan terus sampai Ctrl+C
        """
        print("\n" + "="*60)
        print("TRUE CONTINUOUS SCAN MODE")
        print("="*60)
        print("[*] Press Ctrl+C to stop")
        print("[*] Level 1: Scan semua 254 IP dari 3 oktet base")
        print("[*] Level 2 Explore: Mencari base 3 oktet baru (acak X dan Y)")
        print("[*] Level 2 Exploit: Scan semua 254 IP dari base yang ditemukan")
        print("[*] Tools akan terus berjalan sampai Ctrl+C\n")
        
        # Input base IP untuk Level 1 (3 oktet)
        base_input = input("Base IP untuk Level 1 (3 oktet, e.g., 157.7.44): ").strip()
        
        # Validasi input
        if base_input.count('.') != 2:
            print("[!] Please enter 3 octets (e.g., 157.7.44)")
            return
        
        # Siapkan base untuk Level 1 (tambahkan .1 untuk format)
        base_level1 = base_input + '.1'
        
        # Siapkan base untuk Level 2 (2 oktet pertama)
        # Contoh: "157.7.44" -> ambil "157.7."
        base_two_octets = base_input[:base_input.rfind('.')] + '.'
        
        # Reset semua counters
        self.total_ips_processed = 0
        self.total_mt = 0
        self.total_mtv4 = 0
        self.skip_counter = 0
        self.current_cycle = 0
        
        # Reset state management
        self.scan_level = 1
        self.scan_phase = None
        self.current_base_three_octets = None
        
        print(f"\n[*] Level 1 base: {base_input}.x")
        print(f"[*] Level 2 base: {base_two_octets}x.y")
        print(f"[*] Memulai scan...\n")
        
        self.update_status_bar()
        print()
        
        while self.running:
            
            # ========== LEVEL 1: SCAN SEMUA 254 IP ==========
            if self.scan_level == 1:
                print(f"\n{'='*60}")
                print(f"[LEVEL 1] - Scanning semua 254 IP dari {base_input}.x")
                print(f"{'='*60}")
                
                valid_ips_found = 0
                
                for ip in self.ip_generator.generate_ips_level1_full(base_level1):
                    if not self.running:
                        break
                    
                    # Cek cache dulu
                    if self.cache_manager.is_ip_processed(ip):
                        print(f"[↺] Skipping cached IP: {ip}")
                    else:
                        self.total_ips_processed += 1
                        self.scanner.process_ip(ip)
                        valid_ips_found += 1
                        self.update_status_bar()
                
                # Level 1 selesai, langsung pindah ke Level 2 Explore
                print(f"\n\n{'!'*60}")
                print(f"[!] LEVEL 1 COMPLETED!")
                print(f"[!] Total valid IPs found: {valid_ips_found}")
                print(f"[!] Switching to LEVEL 2 (Explore Mode)...")
                print(f"{'!'*60}\n")
                
                self.scan_level = 2
                self.scan_phase = 'explore'
                self.skip_counter = 0
                self.current_base_three_octets = None
                time.sleep(2)
            
            # ========== LEVEL 2 EXPLORE: MENCARI BASE BARU ==========
            elif self.scan_level == 2 and self.scan_phase == 'explore':
                print(f"\n{'='*60}")
                print(f"[LEVEL 2 - EXPLORE MODE] - Mencari base 3 oktet baru")
                print(f"Base: {base_two_octets}x.y")
                print(f"Skip counter: {self.skip_counter}")
                print(f"{'='*60}")
                
                found_new_base = False
                
                for ip in self.ip_generator.generate_ips_level2_explore(base_two_octets, Config.MAX_VALID_RNG):
                    if not self.running:
                        break
                    
                    if self.cache_manager.is_ip_processed(ip):
                        # SKIP - IP sudah pernah diproses
                        self.skip_counter += 1
                        self.update_status_bar()
                        
                        # Jika skip mencapai 500 tanpa nemu IP baru, reset dan lanjut cari
                        if self.skip_counter >= 500:
                            print(f"\n[!] Skip counter reached 500 without new IP in Explore mode!")
                            print(f"[!] Resetting and continuing search...")
                            self.skip_counter = 0
                            break
                        
                    else:
                        # IP BARU DITEMUKAN!
                        found_new_base = True
                        self.total_ips_processed += 1
                        self.scanner.process_ip(ip)
                        self.update_status_bar()
                        
                        # Ekstrak 3 oktet dari IP yang ditemukan
                        ip_parts = ip.split('.')
                        if len(ip_parts) == 4:
                            new_base = '.'.join(ip_parts[:3]) + '.'
                            
                            print(f"\n{'*'*60}")
                            print(f"[✓] FOUND NEW BASE IN EXPLORE MODE!")
                            print(f"[✓] IP: {ip}")
                            print(f"[✓] New base 3 oktet: {new_base}")
                            print(f"[✓] Switching to EXPLOIT MODE...")
                            print(f"{'*'*60}\n")
                            
                            # Pindah ke exploit mode dengan base yang ditemukan
                            self.scan_phase = 'exploit'
                            self.current_base_three_octets = new_base
                            self.skip_counter = 0
                            break
                
                # Jika tidak menemukan base baru dalam cycle ini, lanjut explore lagi
                if not found_new_base and self.running and self.scan_phase == 'explore':
                    print(f"\n[*] No new base found in this explore cycle")
                    print(f"[*] Continuing explore mode...")
                    time.sleep(5)
            
            # ========== LEVEL 2 EXPLOIT: SCAN SEMUA 254 IP DARI BASE ==========
            elif self.scan_level == 2 and self.scan_phase == 'exploit':
                print(f"\n{'='*60}")
                print(f"[LEVEL 2 - EXPLOIT MODE] - Scanning ALL 254 IPs")
                print(f"Base: {self.current_base_three_octets}x")
                print(f"{'='*60}")
                
                valid_ips_found = 0
                
                for ip in self.ip_generator.generate_ips_level2_exploit_full(self.current_base_three_octets):
                    if not self.running:
                        break
                    
                    if self.cache_manager.is_ip_processed(ip):
                        print(f"[↺] Skipping cached IP: {ip}")
                    else:
                        self.total_ips_processed += 1
                        self.scanner.process_ip(ip)
                        valid_ips_found += 1
                        self.update_status_bar()
                
                # Exploit mode selesai, kembali ke explore mode
                print(f"\n\n{'!'*60}")
                print(f"[!] LEVEL 2 EXPLOIT COMPLETED!")
                print(f"[!] Base: {self.current_base_three_octets}x")
                print(f"[!] Total valid IPs found: {valid_ips_found}")
                print(f"[!] Returning to EXPLORE MODE to find new base...")
                print(f"{'!'*60}\n")
                
                self.scan_phase = 'explore'
                self.current_base_three_octets = None
                self.skip_counter = 0
                time.sleep(2)
            
            # Status update
            if self.running:
                print(f"\n[#] STATUS UPDATE")
                print(f"    Total IP processed: {self.total_ips_processed}")
                print(f"    Total MT found: {self.total_mt}")
                print(f"    Total MTv4 found: {self.total_mtv4}")
                if self.scan_level == 1:
                    print(f"    Current mode: Level 1")
                elif self.scan_phase == 'explore':
                    print(f"    Current mode: Level 2 Explore (skip: {self.skip_counter})")
                else:
                    print(f"    Current mode: Level 2 Exploit (base: {self.current_base_three_octets}x)")
                self.update_status_bar()
    
    def show_stats(self, quiet=False):
        """Tampilkan statistik"""
        if not quiet:
            print("\n" + "="*60)
            print("SYSTEM STATISTICS")
            print("="*60)
        
        cache_stats = self.cache_manager.get_stats()
        print(f"\n📦 Cache Database:")
        for table, count in cache_stats.items():
            if isinstance(count, (int, float)):
                print(f"  - {table}: {count}")
        
        self.proxy_manager.print_stats()
        
        print("\n📁 Output Files:")
        for name, filename in Config.OUTPUT_FILES.items():
            if os.path.exists(filename):
                size = os.path.getsize(filename) / 1024
                print(f"  - {filename}: {size:.2f} KB")
            elif os.path.exists(Config.TEMP_DIR + filename):
                size = os.path.getsize(Config.TEMP_DIR + filename) / 1024
                print(f"  - {filename} (temp): {size:.2f} KB")

def main():
    scanner = MovableTypeMassScanner()
    scanner.run()

if __name__ == "__main__":
    main()