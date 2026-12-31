FROM alpine:3.20
RUN adduser -D -u 1000 toolgate && mkdir -p /app/data && chown -R 1000:1000 /app
WORKDIR /app
COPY toolgate /app/toolgate
USER 1000:1000
EXPOSE 8094
CMD ["/app/toolgate"]
