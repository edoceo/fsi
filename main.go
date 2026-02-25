package main

import (
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"io"
	"log"
	"mime"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/wanglei-coder/go-magic"

	_ "modernc.org/sqlite"
)

// FileInfo represents the file metadata
type FileInfo struct {
	Path     string
	Size     int64
	Mode     os.FileMode
	ModTime  time.Time
	OwnerUID uint32
	OwnerGID uint32
	FileHash string
	MimeType string
	FileType string
	FileLink string
}

// initializeDB creates the database and table if not exists
func initializeDB(db *sql.DB) {
	query := `CREATE TABLE IF NOT EXISTS file_index (
		path TEXT PRIMARY KEY,
		file_type TEXT,
		mime_type TEXT,
		hash TEXT,
		size INTEGER,
		mode TEXT,
		mod_time TEXT,
		owner_uid INTEGER,
		owner_gid INTEGER,
		link TEXT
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
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}

	return hex.EncodeToString(hash.Sum(nil)), nil
}

// detectFileType determines the type of the file
func detectFileType(info os.FileInfo) string {
	mode := info.Mode()
	switch {
	case mode.IsRegular():
		return "regular file"
	case mode.IsDir():
		return "directory"
	case mode&os.ModeSymlink != 0:
		return "symlink"
	case mode&os.ModeSocket != 0:
		return "socket"
	case mode&os.ModeNamedPipe != 0:
		return "named pipe"
	case mode&os.ModeDevice != 0:
		return "device"
	case mode&os.ModeCharDevice != 0:
		return "character device"
	default:
		return "unknown"
	}
}

// var mimeDetector = magicmime.New()
var mimeDetector, err = magic.NewMagic(magic.MagicMimeType | magic.MagicSymLink | magic.MagicError)

func file_mime_type_ex(path string) string {

	mimeType, err := mimeDetector.FromFile(path)
	if err != nil {
		log.Printf("Error getting MIME type for %s: %v", path, err)
		mimeType = "application/octet-stream" // Fallback to "unknown" if we can't determine the type
	}

	return mimeType

}

// Reject List

var reject_pattern_list = []*regexp.Regexp{
	regexp.MustCompile(`(?i)AutofillStates$`),
	regexp.MustCompile(`(?i)Cache/Cache_Data`),
	regexp.MustCompile(`(?i)Default/Code Cache`),
	regexp.MustCompile(`(?i)\.git$`),
	regexp.MustCompile(`(?i)node_modules`),
}

func is_on_reject_list(path string) bool {

	for _, pattern := range reject_pattern_list {
		if pattern.MatchString(path) {
			log.Printf("Skipping directory: %s", path)
			// return true.SkipDir // Skip this directory
			return true
		}
	}

	return false
}

// scanFiles walks through directories and sends file paths to a channel
func scanFiles(root string, rootDev uint64, fileChan chan<- string, wg *sync.WaitGroup) {
	defer close(fileChan)
	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {

		if err != nil {
			log.Printf("Error accessing %s: %v", path, err)
			return nil
		}

		// Get Stat
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			log.Printf("Skipping %s: unable to get stat info", path)
			return nil
		}

		if stat.Dev != rootDev {
			return filepath.SkipDir
		}

		// Update Path
		absPath, err := filepath.Abs(path)
		if err != nil {
			log.Printf("Failed to get absolute path of %s: %v", path, err)
			return nil
		}
		path = absPath

		if info.IsDir() {
			// Check My Reject List
			if is_on_reject_list(path) {
				return filepath.SkipDir
			}
		}

		if !info.IsDir() {
			fileChan <- path
		}

		return nil
	})
	log.Println("DONE scanFiles")
	wg.Done()
}

// processFiles reads file paths, computes metadata, and sends to the database channel
func processFiles(fileChan <-chan string, dbChan chan<- FileInfo, fileWg *sync.WaitGroup) {

	for path := range fileChan {

		info, err := os.Lstat(path)
		if err != nil {
			log.Printf("Failed to stat file %s: %v", path, err)
			continue
		}

		stat, _ := info.Sys().(*syscall.Stat_t)
		fileHash := ""
		if info.Mode().IsRegular() {
			fileHash, _ = computeSHA1(path)
		}
		mimeType := mime.TypeByExtension(filepath.Ext(path))
		fileType := detectFileType(info)

		var fileLink string
		if "symlink" == fileType {
			fileLink, err = os.Readlink(path) // Get symlink target
			if err != nil {
				log.Printf("Error reading symlink %s: %v", path, err)
				// continue
			}
		}

		fileInfo := FileInfo{
			Path:     path,
			Size:     info.Size(),
			Mode:     info.Mode(),
			ModTime:  info.ModTime(),
			OwnerUID: stat.Uid,
			OwnerGID: stat.Gid,
			FileHash: fileHash,
			MimeType: mimeType,
			FileType: fileType,
			FileLink: fileLink,
		}

		dbChan <- fileInfo
	}
	log.Println("DONE processFiles")
	fileWg.Done()
}

// insertFiles reads FileInfo from a channel and inserts into the database
func insertFiles(db *sql.DB, dbChan <-chan FileInfo, wg *sync.WaitGroup) {

	for file := range dbChan {

		log.Printf("INSERT %s", file.Path)

		// INSERT OR REPLACE INTO file_index (path, size, mode, mod_time, owner_uid, owner_gid, hash, mime_type, file_type)
		// VALUES (:path, :size, :mode, :mod_time, :owner_uid, :owner_gid, :hash, :mime_type, :file_type);`,

		_, err := db.Exec(`
		INSERT OR REPLACE INTO file_index (path, size, mode, mod_time, owner_uid, owner_gid, hash, mime_type, file_type, link)
		VALUES (?,?,?,?,?,?,?,?,?,?);`,
			file.Path,
			file.Size,
			file.Mode.String(),
			file.ModTime.Format(time.RFC3339),
			file.OwnerUID,
			file.OwnerGID,
			file.FileHash,
			file.MimeType,
			file.FileType,
			file.FileLink,
		)

		if err != nil {
			log.Printf("Failed to insert %s: %v", file.Path, err)
		} else {
			// rowsAffected, _ := res.RowsAffected()
			// log.Printf("Inserted %s (affected rows: %d)", file.Path, rowsAffected)
		}
	}
	log.Println("DONE insertFiles")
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

	var mainWg sync.WaitGroup

	fileChan := make(chan string, 100)
	var fileWg sync.WaitGroup

	dbChan := make(chan FileInfo, 100)

	mainWg.Add(1)
	go scanFiles(root, rootSys.Dev, fileChan, &mainWg)

	numWorker := 5
	for i := 0; i < numWorker; i++ {
		fileWg.Add(1)
		go processFiles(fileChan, dbChan, &fileWg)
	}

	mainWg.Add(1)
	go func() {
		go insertFiles(db, dbChan, &mainWg)
	}()

	// Wait for Processing
	go func() {
		fileWg.Wait()
		close(dbChan)
	}()

	log.Println("Waiting...")
	mainWg.Wait()
	log.Println("Indexing complete.")
}
