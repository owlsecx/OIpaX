from __future__ import annotations

# ═══════════════════════════════════════════════════════════════
# COLLECTION GUIDE  (read-only commands that produce the inputs)
# ═══════════════════════════════════════════════════════════════


COLLECT_GUIDE = """# ── OIpaX input collection (run on an IdM server as an admin; all commands are read-only) ──
kinit admin
mkdir -m 0700 -p ~/oipax-exports && cd ~/oipax-exports
ipa config-show --all                > config.txt
ipa pwpolicy-find --all              > pwpolicy.txt
ipa hbacrule-find --all              > hbac.txt
ipa sudorule-find --all              > sudo.txt
ipa user-find --all --sizelimit=0    > users.txt
ipa service-find --all --sizelimit=0 > services.txt
ipa dnszone-find --all               > dnszone.txt        # optional (integrated DNS)
for p in $(ipa certprofile-find --pkey-only | awk '/Profile ID:/{print $3}'); do
    ipa certprofile-show "$p" --out "profile-$p.cfg" >/dev/null
done
# Then audit (exports hold directory data — keep them 0600, delete after use):
#   sudo OIpaX --root / --exports ~/oipax-exports
#   OIpaX --root /mnt/ipa-image --exports ./oipax-exports --sarif -o oipax.sarif
"""
