# A Debian host with a REAL systemd as PID 1, the distribution's own python3 and python3-cryptography (not pip), used to run install.sh and the hardened unit for real.
# Needs: docker run --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw  (test harness only; never how the agent itself is run)
FROM debian:bookworm-slim
ENV container=docker DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus python3 python3-cryptography util-linux procps ca-certificates iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /lib/systemd/system/multi-user.target.wants/* /etc/systemd/system/*.wants/* /lib/systemd/system/local-fs.target.wants/* /lib/systemd/system/sockets.target.wants/*udev* \
    /lib/systemd/system/sockets.target.wants/*initctl* /lib/systemd/system/sysinit.target.wants/systemd-tmpfiles-setup* /lib/systemd/system/systemd-update-utmp*
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
