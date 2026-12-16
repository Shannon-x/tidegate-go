package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"tidegate/internal/rules"
)

// 自己维护的规则文件在第一行写上这个标记，fetch-rules 不会覆盖它们，
// 只会沿着它们的 include 去下载上游列表。
const curatedMarker = rules.CuratedMarker

var listName = regexp.MustCompile(`^[a-z0-9][a-z0-9!_.-]*$`)

// cmdFetchRules 从 v2fly/domain-list-community 下载规则目录里用到的上游列表。
func cmdFetchRules(args []string) error {
	fs := flag.NewFlagSet("fetch-rules", flag.ExitOnError)
	dir := fs.String("d", "/etc/tidegate/rules", "规则目录")
	base := fs.String("base", "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/", "上游列表的地址前缀")
	if err := fs.Parse(args); err != nil {
		return err
	}

	entries, err := os.ReadDir(*dir)
	if err != nil {
		return err
	}
	curated := map[string]bool{}
	var queue []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(*dir, e.Name()))
		if err != nil {
			return err
		}
		if !bytes.HasPrefix(data, []byte(curatedMarker)) {
			continue
		}
		curated[e.Name()] = true
		incs, _, err := rules.Scan(data)
		if err != nil {
			return fmt.Errorf("%s：%w", e.Name(), err)
		}
		queue = append(queue, incs...)
	}
	if len(curated) == 0 {
		return fmt.Errorf("%s 里没有找到以 %q 开头的规则文件", *dir, curatedMarker)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	done := map[string]bool{}
	var updated, kept, failed []string
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if done[name] || curated[name] {
			continue
		}
		done[name] = true
		if !listName.MatchString(name) {
			return fmt.Errorf("列表名 %q 不合法", name)
		}
		path := filepath.Join(*dir, name)
		data, err := download(client, *base+url.PathEscape(name))
		var incs []string
		if err == nil {
			incs, _, err = rules.Scan(data)
		}
		if err != nil {
			// 下载或校验失败：保留本地旧文件继续用；本地也没有才算失败。
			old, rerr := os.ReadFile(path)
			if rerr != nil {
				failed = append(failed, fmt.Sprintf("%s（%v）", name, err))
				continue
			}
			kept = append(kept, name)
			incs, _, _ = rules.Scan(old)
			queue = append(queue, incs...)
			continue
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, data, 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
		updated = append(updated, name)
		queue = append(queue, incs...)
	}
	sort.Strings(updated)
	fmt.Printf("已更新 %d 个上游列表。\n", len(updated))
	if len(kept) > 0 {
		sort.Strings(kept)
		fmt.Printf("以下 %d 个下载失败，沿用本地旧文件：%v\n", len(kept), kept)
	}
	if len(failed) > 0 {
		return fmt.Errorf("以下列表下载失败且本地没有旧文件：%v", failed)
	}
	fmt.Println("规则已就绪。运行中的服务用 systemctl reload tidegate（或 kill -HUP）加载新规则。")
	return nil
}

func download(client *http.Client, u string) ([]byte, error) {
	return downloadLimit(client, u, 8<<20)
}

// downloadLimit 下载一个文件，超过 max 字节视为失败（不返回截断的内容）。
func downloadLimit(client *http.Client, u string, max int64) ([]byte, error) {
	resp, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("文件超过 %d 字节的上限", max)
	}
	return data, nil
}
