CGO_ENABLED=0 GOOS=linux GOARCH=386 go build -o braissh-linux32
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o braissh-win64.exe
