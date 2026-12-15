# Disposable test machine for tests/legacy (see README.md): Ubuntu 24.04
# with systemd, a user manager (dbus-user-session, logind for linger),
# python3 for the harness and the mock Gateway, curl for the setup
# scripts, iproute2/procps for evidence. The same image runs without
# systemd (harness mode "plain").
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus dbus-user-session libpam-systemd \
      python3 iproute2 procps curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && systemctl mask getty.target console-getty.service systemd-timesyncd.service \
      systemd-resolved.service systemd-networkd.service systemd-networkd-wait-online.service \
      systemd-udevd.service systemd-udev-trigger.service apt-daily.timer apt-daily-upgrade.timer \
      motd-news.timer e2scrub_all.timer fstrim.timer
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
