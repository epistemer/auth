module github.com/epistemer/auth/apikey

go 1.26.0

require (
	github.com/epistemer/auth v0.4.1
	github.com/epistemer/errors v0.1.0
	go.etcd.io/bbolt v1.5.0
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/epistemer/cfgx v0.2.0 // indirect
	github.com/epistemer/i18n v0.3.1 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace github.com/epistemer/auth => ../
