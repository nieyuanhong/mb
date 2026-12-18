FROM alpine:3.22
RUN sed -i 's/dl-cdn.alpinelinux.org/mirrors.ustc.edu.cn/g' /etc/apk/repositories \
 && apk add --no-cache ca-certificates tzdata
COPY mb-relay-linux-amd64 /usr/local/bin/mb-relay
RUN chmod 0755 /usr/local/bin/mb-relay
ENTRYPOINT ["/usr/local/bin/mb-relay"]
