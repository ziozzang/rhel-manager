FROM registry.access.redhat.com/ubi9/ubi@sha256:d23de56b875028e6e557a45a635792feecae22f74fe7794dba41198cae0cc16b
# UBI ships the RPM runtime but omits rpm-devel. Use only the matching EL9
# development headers. The C oracle links the unmodified UBI shared library.
ADD --checksum=sha256:706e6b6f904996b9dcb507a7e5704a62f4889a1f37b11d58679a5c516bb2da7b https://dl.rockylinux.org/pub/rocky/9/AppStream/x86_64/os/Packages/r/rpm-devel-4.16.1.3-43.el9_9.x86_64.rpm /tmp/rpm-devel.rpm
RUN dnf -y install gcc cpio diffutils && dnf clean all && mkdir -p /opt/rpm-devel && cd /opt/rpm-devel && rpm2cpio /tmp/rpm-devel.rpm | cpio -id './usr/include/*'
COPY rpm-oracle.c /tmp/rpm-oracle.c
RUN cc -O2 -Wall -Werror -I/opt/rpm-devel/usr/include /tmp/rpm-oracle.c -l:librpmio.so.9 -o /usr/local/bin/rpm-oracle
