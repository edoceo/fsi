package main

import (
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"log"
	"mime"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	_ "modernc.org/sqlite"
)

// FileInfo represents the file metadata
type FileInfo struct {
	Path      string
	Size      int64
	Mode      os.FileMode
	ModTime   time.Time
	OwnerUID  uint32
	OwnerGID  uint32
	SHA1Hash  string
	MimeType  string
}

// initializeDB creates the database and table if not exists
func initializeDB(db *sql.DB) {
	query := `CREATE TABLE IF NOT EXISTS files (
		path TEXT PRIMARY KEY,
		size INTEGER,
		mode TEXT,
		mod_time TEXT,
		owner_uid INTEGER,
		owner_gid INTEGER,
		sha1_hash TEXT,
		mime_type TEXT
	);`
	_, err := db.Exec(query)
	if err != nil {
		log.Fatalf("Failed to create table: %v", err)
	}
}

// computeSHA1 generates a SHA-1 hash for a file
func computeSHA1(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	hash := sha1.New()
	if _, err := file.Copy(hash, file); err != nil {
		return "", err
	}

	return hex.EncodeToString(hash.Sum(nil)), nil
}

// scanFiles walks through directories and sends file paths to a channel
func scanFiles(root string, rootDev uint64, fileChan chan<- string, wg *sync.WaitGroup) {
	defer close(fileChan)
	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			log.Printf("Error accessing %s: %v", path, err)
			return nil
		}

		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			log.Printf("Skipping %s: unable to get stat info", path)
			return nil
		}

		if stat.Dev != rootDev {
			return filepath.SkipDir
		}

		if !info.IsDir() {
			fileChan <- path
		}
		return nil
	})
	wg.Done()
}

// processFiles reads file paths, computes metadata, and sends to the database channel
func processFiles(fileChan <-chan string, dbChan chan<- FileInfo, wg *sync.WaitGroup) {
	for path := range fileChan {
		info, err := os.Stat(path)
		if err != nil {
			log.Printf("Failed to stat file %s: %v", path, err)
			continue
		}

		stat, _ := info.Sys().(*syscall.Stat_t)
		sha1Hash, _ := computeSHA1(path)
		mimeType := mime.TypeByExtension(filepath.Ext(path))

		fileInfo := FileInfo{
			Path:     path,
			Size:     info.Size(),
			Mode:     info.Mode(),
			ModTime:  info.ModTime(),
			OwnerUID: stat.Uid,
			OwnerGID: stat.Gid,
			SHA1Hash: sha1Hash,
			MimeType: mimeType,
		}

		dbChan <- fileInfo
	}
	wg.Done()
}

// insertFiles reads FileInfo from a channel and inserts into the database
func insertFiles(db *sql.DB, dbChan <-chan FileInfo, wg *sync.WaitGroup) {
	for file := range dbChan {
		_, err := db.Exec(`INSERT OR REPLACE INTO files (path, size, mode, mod_time, owner_uid, owner_gid, sha1_hash, mime_type) 
		VALUES (?, ?, ?, ?, ?, ?, ?, ?);`,
			file.Path, file.Size, file.Mode.String(), file.ModTime.Format(time.RFC3339), file.OwnerUID, file.OwnerGID, file.SHA1Hash, file.MimeType)
		if err != nil {
			log.Printf("Failed to insert %s: %v", file.Path, err)
		}
	}
	wg.Done()
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("Usage: go run main.go <directory>")
	}
	root := os.Args[1]

	rootStat, err := os.Stat(root)
	if err != nil {
		log.Fatalf("Failed to stat root directory: %v", err)
	}

	rootSys, ok := rootStat.Sys().(*syscall.Stat_t)
	if !ok {
		log.Fatal("Failed to retrieve root filesystem info")
	}

	db, err := sql.Open("sqlite", "file:indexed_files.db")
	if err != nil {
		log.Fatalf("Failed to open database: %v", err)
	}
	defer db.Close()

	initializeDB(db)

	fileChan := make(chan string, 100)
	dbChan := make(chan FileInfo, 100)
	var wg sync.WaitGroup

	wg.Add(1)
	go scanFiles(root, rootSys.Dev, fileChan, &wg)

	for i := 0; i < 5; i++ {
		wg.Add(1)
		go processFiles(fileChan, dbChan, &wg)
	}

	wg.Add(1)
	go insertFiles(db, dbChan, &wg)

	wg.Wait()
	close(dbChan)
	log.Println("Indexing complete.")
}
