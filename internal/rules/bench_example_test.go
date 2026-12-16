package rules

import (
	"net/netip"
	"os"
	"testing"

	"tidegate/internal/config"
)

// 用仓库里的示例配置和 geosite.dat 量一次分类的耗时。
//
//	TIDEGATE_EXAMPLE=/path/config.yaml go test -bench ExampleLookup ./internal/rules/
func BenchmarkExampleLookup(b *testing.B) {
	path := os.Getenv("TIDEGATE_EXAMPLE")
	if path == "" {
		b.Skip("设置 TIDEGATE_EXAMPLE=配置文件 后运行")
	}
	cfg, err := config.Load(path)
	if err != nil {
		b.Fatal(err)
	}
	cf, err := Build(cfg)
	if err != nil {
		b.Fatal(err)
	}
	domains := []string{
		"chatgpt.com", "www.youtube.com", "r3---sn-abc.googlevideo.com", "mail.google.com", "github.com",
		"www.netflix.com", "cdn.some-unknown-site.example", "api.another-unknown.example.co.uk", "web.telegram.org",
		"static.xx.fbcdn.net", "www.bilibili.com", "download.windowsupdate.com",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cf.Lookup(domains[i%len(domains)], netip.Addr{})
	}
}
