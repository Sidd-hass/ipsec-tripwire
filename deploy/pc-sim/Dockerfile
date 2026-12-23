# Test copy of the PC (Ubuntu 22.04 like the real one) with systemd, MariaDB, a small backend API and the Sentinel
# isolation agent. Only for testing the Detach -> lock -> reboot -> unlock flow on the laptop. "Reboot" = the
# container's systemd exits and Docker starts it again (--restart always).
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv mariadb-server python3 \
      python3-pymysql curl iproute2 && apt-get clean && rm -rf /var/lib/apt/lists/*
# trim systemd units that make no sense in a container
RUN find /lib/systemd/system/sysinit.target.wants/ -type l ! -name 'systemd-tmpfiles-setup*' -delete; \
    rm -f /lib/systemd/system/sockets.target.wants/*udev* /lib/systemd/system/local-fs.target.wants/* \
          /lib/systemd/system/getty.target.wants/* /etc/systemd/system/getty.target.wants/*
COPY files/pp-backend.py /opt/pp-backend/app.py
COPY files/pp-backend.service files/sentinel-isolation.service /etc/systemd/system/
COPY files/dbinit.sql /opt/pp-backend/dbinit.sql
RUN systemctl enable mariadb pp-backend sentinel-isolation && mkdir -p /etc/swanctl/conf.d /var/lib/sentinel
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
