module yamabiko-ios

go 1.27.4

tool github.com/egoist/mygo/cmd/mygo

require (
	github.com/AFK-in-RL/tsubasa v1.0.0-rc.1
	github.com/egoist/mygo v1.0.0-beta.12
)

replace github.com/AFK-in-RL/tsubasa => ./third_party/tsubasa

require (
	github.com/ProtonMail/go-crypto v1.4.1 // indirect
	github.com/cloudflare/circl v1.6.2 // indirect
	github.com/ebitengine/purego v0.11.1 // indirect
	github.com/klauspost/compress v1.18.6 // indirect
	github.com/ulikunitz/xz v0.5.15 // indirect
	go.digitalxero.dev/rpm v0.3.4 // indirect
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/image v0.46.0 // indirect
	golang.org/x/net v0.60.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.43.0 // indirect
)
