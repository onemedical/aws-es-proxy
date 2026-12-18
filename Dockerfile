FROM 329601960842.dkr.ecr.us-east-1.amazonaws.com/docker/library/golang:1.27-alpine AS build

WORKDIR /go/src/github.com/abutaha/aws-es-proxy
COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -o aws-es-proxy

FROM 329601960842.dkr.ecr.us-east-1.amazonaws.com/docker/library/alpine:3.25
LABEL name="aws-es-proxy" \
      version="latest"

RUN apk upgrade --no-cache && \
    apk add --no-cache ca-certificates
WORKDIR /home/
COPY --from=build /go/src/github.com/abutaha/aws-es-proxy/aws-es-proxy /usr/local/bin/

ENV PORT_NUM=9200
EXPOSE ${PORT_NUM}

ENTRYPOINT ["aws-es-proxy"]
CMD ["-h"]
