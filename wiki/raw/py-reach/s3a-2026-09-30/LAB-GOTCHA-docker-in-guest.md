# Lab gotcha (2026-09-30): installing Docker inside the memsbom-vm2 guest breaks host SSH

**Symptom.** Right after `apt-get install docker.io` in the guest, host → guest SSH
(`127.0.0.1:2223`) hangs at "banner exchange". The VM is alive (console responds, idle CPU,
outbound NTP works); a reboot does not help.

**Cause.** Host SSH reaches QEMU through the host's Docker bridge, so the guest sees the client
from **172.17.0.0/16**. The guest's own Docker creates `docker0` on the *same* 172.17.0.0/16, so
the guest routes its SYN-ACKs into its local bridge instead of back out through `ens3`.

**Diagnosis that worked.** QEMU monitor `info usernet` shows `TCP[SYN_SENT] … 10.0.2.15:22`;
SSH from *inside* the container (`docker exec memsbom-vm2 ssh -i /lab/ssh_key -p 2222
lab@127.0.0.1`) still works, and `ip route` in the guest shows `172.17.0.0/16 dev docker0`.

**Fix.** In the guest: `/etc/docker/daemon.json` =
`{"bip": "10.199.0.1/24", "default-address-pools": [{"base": "10.200.0.0/16", "size": 24}]}`,
then `systemctl restart docker`. Persistent across reboots.

**Side effect of the recovery.** The VM was reset once (user-approved), which ended the processes
still running from the 2026-09-27 VEX-Bench run. Their dumps and results were already on disk.
