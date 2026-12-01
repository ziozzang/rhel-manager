FROM quay.io/rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4
RUN dnf -y install systemd iproute procps-ng python3 dnf-plugins-core && dnf clean all
ENV container=docker
CMD ["/sbin/init"]
# Keep the package offline for the controlled replacement test at runtime.
RUN mkdir /opt/oracle-rpms && dnf download --destdir /opt/oracle-rpms "$(rpm -q zlib)" && dnf clean all
