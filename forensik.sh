#!/bin/bash
# Forensik-script — kompromitteret SkilsmisseVejen server 2026-05-28
# Kører i Hetzner rescue mode på mountet disk i /mnt/sda1
# Ingen ændringer på den kompromitterede disk — kun læsning

REPORT=/tmp/forensik-rapport.txt
DISK=/mnt/sda1

echo "=== SkilsmisseVejen Forensik-rapport ===" > $REPORT
echo "Dato: $(date)" >> $REPORT
echo "Server: $(hostname)" >> $REPORT
echo "Rescue IP: $(ip -4 addr show eth0 | grep inet | awk '{print $2}')" >> $REPORT
echo "" >> $REPORT

# ===== 1. SYSTEMINFO =====
echo "=== 1. OS PÅ KOMPROMITTERET DISK ===" >> $REPORT
cat $DISK/etc/os-release 2>/dev/null >> $REPORT
echo "" >> $REPORT
echo "Hostname: $(cat $DISK/etc/hostname 2>/dev/null)" >> $REPORT
echo "" >> $REPORT

# ===== 2. SSH AUTHORIZED KEYS — bagdøre? =====
echo "=== 2. SSH AUTHORIZED_KEYS PÅ ALLE BRUGERE ===" >> $REPORT
for f in $DISK/root/.ssh/authorized_keys $DISK/home/*/.ssh/authorized_keys; do
  if [ -f "$f" ]; then
    echo "--- $f ---" >> $REPORT
    ls -la "$f" >> $REPORT
    cat "$f" >> $REPORT
    echo "" >> $REPORT
  fi
done

# ===== 3. /ETC/PASSWD — nye brugere? =====
echo "=== 3. SYSTEMBRUGERE (/etc/passwd) ===" >> $REPORT
cat $DISK/etc/passwd >> $REPORT
echo "" >> $REPORT
echo "=== Brugere med UID >= 1000 (rigtige brugere): ===" >> $REPORT
awk -F: '$3 >= 1000 {print $1, "UID:"$3, "Home:"$6, "Shell:"$7}' $DISK/etc/passwd >> $REPORT
echo "" >> $REPORT

# ===== 4. SHADOW — ekstra passwords? =====
echo "=== 4. SHADOW (sidste password-ændringer) ===" >> $REPORT
awk -F: '{print $1, "Last change:"$3, "(days since epoch)"}' $DISK/etc/shadow 2>/dev/null | head -30 >> $REPORT
echo "" >> $REPORT

# ===== 5. AUTH LOG — login-attempts =====
echo "=== 5. AUTH.LOG — SSH login forsøg (sidste 200 linjer) ===" >> $REPORT
if [ -f $DISK/var/log/auth.log ]; then
  tail -200 $DISK/var/log/auth.log >> $REPORT
elif [ -f $DISK/var/log/auth.log.1 ]; then
  tail -200 $DISK/var/log/auth.log.1 >> $REPORT
fi
echo "" >> $REPORT

echo "=== 5b. AUTH.LOG — SUCCESSFUL LOGINS (Accepted) ===" >> $REPORT
grep -h "Accepted" $DISK/var/log/auth.log* 2>/dev/null | tail -50 >> $REPORT
echo "" >> $REPORT

echo "=== 5c. AUTH.LOG — FAILED LOGINS COUNT per IP ===" >> $REPORT
grep -h "Failed password" $DISK/var/log/auth.log* 2>/dev/null | \
  awk '{for(i=1;i<=NF;i++){if($i=="from"){print $(i+1)}}}' | sort | uniq -c | sort -rn | head -20 >> $REPORT
echo "" >> $REPORT

# ===== 6. CRON-JOBS — bagdøre? =====
echo "=== 6. CRON-JOBS ===" >> $REPORT
echo "--- /etc/crontab ---" >> $REPORT
cat $DISK/etc/crontab 2>/dev/null >> $REPORT
echo "" >> $REPORT
echo "--- /etc/cron.d/ ---" >> $REPORT
ls -la $DISK/etc/cron.d/ 2>/dev/null >> $REPORT
for f in $DISK/etc/cron.d/*; do
  echo "--- $f ---" >> $REPORT
  cat "$f" >> $REPORT
done
echo "" >> $REPORT
echo "--- /var/spool/cron/crontabs/ ---" >> $REPORT
ls -la $DISK/var/spool/cron/crontabs/ 2>/dev/null >> $REPORT
for f in $DISK/var/spool/cron/crontabs/*; do
  echo "--- $f ---" >> $REPORT
  cat "$f" >> $REPORT
done
echo "" >> $REPORT

# ===== 7. SYSTEMD-UNITS — bagdøre? =====
echo "=== 7. CUSTOM SYSTEMD-UNITS (i /etc/systemd) ===" >> $REPORT
find $DISK/etc/systemd/system -name "*.service" -o -name "*.timer" 2>/dev/null | head -50 >> $REPORT
echo "" >> $REPORT
echo "=== 7b. SYSTEMD UNITS ÆNDRET SIDSTE 7 DAGE ===" >> $REPORT
find $DISK/etc/systemd -mtime -7 -type f 2>/dev/null >> $REPORT
echo "" >> $REPORT

# ===== 8. SENESTE FILÆNDRINGER — hvad har hackeren rørt? =====
echo "=== 8. SENESTE ÆNDREDE FILER (mtime sidste 5 dage, i /etc /root /home /tmp /var) ===" >> $REPORT
find $DISK/etc $DISK/root $DISK/home $DISK/var/spool $DISK/usr/local -mtime -5 -type f 2>/dev/null | head -200 >> $REPORT
echo "" >> $REPORT

# ===== 9. /TMP og /VAR/TMP — malware drops? =====
echo "=== 9. FILER I /TMP OG /VAR/TMP ===" >> $REPORT
ls -laR $DISK/tmp 2>/dev/null | head -100 >> $REPORT
echo "--- /var/tmp ---" >> $REPORT
ls -laR $DISK/var/tmp 2>/dev/null | head -50 >> $REPORT
echo "" >> $REPORT

# ===== 10. BASH HISTORY — hvad har angriberen kørt? =====
echo "=== 10. BASH HISTORY ===" >> $REPORT
for f in $DISK/root/.bash_history $DISK/home/*/.bash_history; do
  if [ -f "$f" ]; then
    echo "--- $f ($(stat -c '%y' $f)) ---" >> $REPORT
    cat "$f" >> $REPORT
    echo "" >> $REPORT
  fi
done

# ===== 11. SSH-KONFIG =====
echo "=== 11. SSH SERVER CONFIG ===" >> $REPORT
cat $DISK/etc/ssh/sshd_config 2>/dev/null | grep -v "^#" | grep -v "^$" >> $REPORT
echo "" >> $REPORT

# ===== 12. APT HISTORY — nye pakker? =====
echo "=== 12. APT HISTORY — sidste 50 installations/upgrades ===" >> $REPORT
zcat -f $DISK/var/log/apt/history.log* 2>/dev/null | tail -200 >> $REPORT
echo "" >> $REPORT

# ===== 13. FAIL2BAN — eksisterer den? =====
echo "=== 13. FAIL2BAN STATUS ===" >> $REPORT
if [ -d $DISK/etc/fail2ban ]; then
  echo "Fail2ban INSTALLERET" >> $REPORT
  ls $DISK/etc/fail2ban/ >> $REPORT
else
  echo "❌ FAIL2BAN IKKE INSTALLERET — kritisk sikkerhedshul" >> $REPORT
fi
echo "" >> $REPORT

# ===== 14. UFW/IPTABLES =====
echo "=== 14. FIREWALL-REGLER ===" >> $REPORT
echo "--- /etc/ufw ---" >> $REPORT
ls $DISK/etc/ufw 2>/dev/null >> $REPORT
cat $DISK/etc/ufw/user.rules 2>/dev/null | head -30 >> $REPORT
echo "" >> $REPORT
echo "--- iptables-saved ---" >> $REPORT
cat $DISK/etc/iptables/rules.v4 2>/dev/null | head -30 >> $REPORT
echo "" >> $REPORT

# ===== 15. PROCESSER DER STARTER VED BOOT (rc.local etc) =====
echo "=== 15. RC.LOCAL OG STARTUP-SCRIPTS ===" >> $REPORT
cat $DISK/etc/rc.local 2>/dev/null >> $REPORT
echo "" >> $REPORT

# ===== 16. POSTGRESQL — er klientdata rørt? =====
echo "=== 16. POSTGRESQL LOGS (sidste 100 linjer) ===" >> $REPORT
find $DISK/var/log/postgresql -name "*.log" -mtime -7 2>/dev/null | head -3 | xargs tail -100 2>/dev/null >> $REPORT
echo "" >> $REPORT

# ===== 17. NETSTAT-AGTIG INFO FRA /proc =====
echo "=== 17. /etc/hosts ===" >> $REPORT
cat $DISK/etc/hosts >> $REPORT
echo "" >> $REPORT

echo "=== SLUT PÅ RAPPORT ===" >> $REPORT
echo "Fil: $REPORT" >> $REPORT
echo "Størrelse: $(wc -l < $REPORT) linjer" >> $REPORT

echo ""
echo "✅ Rapport gemt i $REPORT"
echo "Kør: less $REPORT  for at se den"
echo "Eller: wc -l $REPORT  for at se hvor mange linjer den fylder"
