package gui

import (
	"encoding/base64"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gotk3/gotk3/gdk"
	"github.com/gotk3/gotk3/glib"
	"github.com/gotk3/gotk3/gtk"
	"github.com/rs/zerolog"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

const (
	COLUMN_SERIAL = iota
	COLUMN_THUMB
	COLUMN_SUBJ
	COLUMN_TILL

	fileLabelDefaultText = `No PDF file selected. Drag and drop file into this window to sign.`
)

type gui struct {
	log        *zerolog.Logger
	cfg        *model.Config
	mainWin    *gtk.Window
	listStore  *gtk.ListStore
	closeChan  chan bool
	icon       *gdk.Pixbuf
	onFileSign model.FileDropFunc

	fileName   string
	certSerial string
}

func New(log *zerolog.Logger, cfg *model.Config, closeChan chan bool) (*gui, error) {
	iconBytes, _ := base64.StdEncoding.DecodeString(model.AppIcon)
	icon, err := gdk.PixbufNewFromDataOnly(iconBytes)
	if err != nil {
		return nil, err
	}

	g := &gui{
		log:       log,
		cfg:       cfg,
		closeChan: closeChan,
		icon:      icon,
	}

	err = g.start()
	if err != nil {
		return nil, err
	}

	return g, nil
}

func (g *gui) OnFileDrop(f model.FileDropFunc) {
	g.onFileSign = f
}

func (g *gui) UpdateList(list []*model.Certificate) {
	glib.IdleAdd(func() bool {
		g.listStore.Clear()
		if len(list) == 0 {
			_ = g.addRow([]interface{}{
				"",
				"Please attach your cryptographic device",
				"",
				"",
			})
			return false
		}
		for _, c := range list {
			_ = g.addRow([]interface{}{
				c.SerialNumber,
				c.Thumbprint,
				c.IssuedTo,
				c.ValidTill.Format(time.DateOnly),
			})
		}
		return false
	})
}

func (g *gui) RequestPass(certTitle string) string {
	passChan := make(chan string, 1)

	glib.IdleAdd(func() bool {
		win, err := gtk.WindowNew(gtk.WINDOW_TOPLEVEL)
		if err != nil {
			close(passChan)
			return false
		}
		win.SetIcon(g.icon)

		label, _ := gtk.LabelNew(`IRMS portal requests your signature.
Please enter password for certificate:

` + certTitle)
		label.SetHExpand(true)
		label.SetHAlign(gtk.ALIGN_START)

		passwordEntry, _ := gtk.EntryNew()
		passwordEntry.SetVisibility(false)
		passwordEntry.SetPlaceholderText("Certificate password")

		var once sync.Once
		submit := func() {
			once.Do(func() {
				password, _ := passwordEntry.GetText()
				passChan <- password
				win.Close()
			})
		}
		cancel := func() {
			once.Do(func() {
				close(passChan)
				win.Close()
			})
		}
		win.Connect("destroy", cancel)

		passwordEntry.Connect("activate", submit)

		signBtn, _ := gtk.ButtonNewWithLabel("Sign")
		signBtn.Connect("clicked", submit)

		cancelBtn, _ := gtk.ButtonNewWithLabel("Cancel")
		cancelBtn.Connect("clicked", cancel)

		img, err := gtk.ImageNewFromPixbuf(g.icon)
		if err != nil {
			close(passChan)
			return false
		}

		grid, _ := gtk.GridNew()
		grid.SetBorderWidth(10)
		grid.SetColumnSpacing(10)
		grid.SetRowSpacing(10)
		grid.SetHExpand(true)
		grid.SetVExpand(true)
		grid.SetOrientation(gtk.ORIENTATION_VERTICAL)
		grid.Attach(img, 0, 0, 1, 3)
		grid.Attach(label, 1, 0, 2, 1)
		grid.Attach(passwordEntry, 1, 1, 2, 1)
		grid.Attach(signBtn, 1, 2, 1, 1)
		grid.Attach(cancelBtn, 2, 2, 1, 1)

		win.Add(grid)
		win.SetTransientFor(g.mainWin)
		win.SetModal(true)
		win.SetDefaultSize(250, 100)
		win.SetTitle("IRMSigner password")
		win.ShowAll()
		win.Present()
		passwordEntry.GrabFocus()
		return false
	})

	return <-passChan
}

func (g *gui) StartSpinner() (func(), error) {
	type result struct {
		stop func()
		err  error
	}
	resultChan := make(chan result, 1)

	glib.IdleAdd(func() bool {
		win, err := gtk.WindowNew(gtk.WINDOW_TOPLEVEL)
		if err != nil {
			resultChan <- result{nil, err}
			return false
		}
		win.SetIcon(g.icon)

		label, _ := gtk.LabelNew(`Signing document...`)
		label.SetHExpand(true)
		label.SetHAlign(gtk.ALIGN_CENTER)

		spinner, _ := gtk.SpinnerNew()

		img, err := gtk.ImageNewFromPixbuf(g.icon)
		if err != nil {
			resultChan <- result{nil, err}
			return false
		}
		grid, _ := gtk.GridNew()
		grid.SetBorderWidth(10)
		grid.SetColumnSpacing(10)
		grid.SetRowSpacing(10)
		grid.SetHExpand(true)
		grid.SetVExpand(true)
		grid.SetOrientation(gtk.ORIENTATION_VERTICAL)
		grid.Attach(img, 0, 0, 1, 2)
		grid.Attach(label, 1, 0, 1, 1)
		grid.Attach(spinner, 1, 1, 1, 1)

		win.Add(grid)
		win.SetModal(true)
		win.SetDefaultSize(250, 100)
		win.SetTitle("IRMSigner Wait...")
		win.ShowAll()
		spinner.Start()

		resultChan <- result{func() {
			glib.IdleAddPriority(glib.PRIORITY_HIGH, func() bool {
				spinner.Stop()
				win.Close()
				return false
			})
		}, nil}
		return false
	})

	r := <-resultChan
	return r.stop, r.err
}

func (g *gui) ShowMessage(text, status string) error {
	return g.showMessage(text, status, func() {})
}

// ShowFatalError shows a message and closes the app after it.
func (g *gui) ShowFatalError(text string) error {
	return g.showMessage(text, "Fatal error", g.Stop)
}

func (g *gui) showMessage(text, status string, onClose func()) error {
	glib.IdleAdd(func() bool {
		win, err := gtk.WindowNew(gtk.WINDOW_TOPLEVEL)
		if err != nil {
			return false
		}
		win.SetIcon(g.icon)

		label, _ := gtk.LabelNew(text)
		label.SetHExpand(true)
		label.SetHAlign(gtk.ALIGN_START)

		closeBtn, _ := gtk.ButtonNewWithLabel("OK")
		closeBtn.Connect("clicked", func() {
			win.Close()
		})

		img, err := gtk.ImageNewFromPixbuf(g.icon)
		if err != nil {
			return false
		}
		grid, _ := gtk.GridNew()
		grid.SetBorderWidth(10)
		grid.SetColumnSpacing(10)
		grid.SetRowSpacing(10)
		grid.SetHExpand(true)
		grid.SetVExpand(true)
		grid.SetOrientation(gtk.ORIENTATION_VERTICAL)
		grid.Attach(img, 0, 0, 1, 2)
		grid.Attach(label, 1, 0, 1, 1)
		grid.Attach(closeBtn, 1, 1, 1, 1)

		win.Add(grid)
		win.SetModal(true)
		win.SetDefaultSize(250, 100)
		win.SetTitle("IRMSigner " + status)
		win.Connect("destroy", onClose)
		win.ShowAll()
		return false
	})
	return nil
}

func (g *gui) Stop() {
	gtk.MainQuit()
}

func (g *gui) Run() {
	gtk.Main()
}

func (g *gui) start() error {
	gtk.Init(nil)

	win, err := gtk.WindowNew(gtk.WINDOW_TOPLEVEL)
	if err != nil {
		return err
	}
	g.mainWin = win
	win.SetIcon(g.icon)
	win.SetTitle("IRMSigner " + model.Version)
	win.SetDefaultSize(250, 100)
	win.Connect("destroy", func() {
		close(g.closeChan)
		gtk.MainQuit()
	})

	label, _ := gtk.LabelNew(`This application signs documents from IRMS portal with your certificate.
You will be asked for a password when IRMS portal requests signature.`)
	label.SetHExpand(true)
	label.SetHAlign(gtk.ALIGN_START)

	signBtn, _ := gtk.ButtonNewWithLabel("Sign file")
	signBtn.SetSensitive(false)

	treeView, listStore, err := g.setupTreeView()
	if err != nil {
		return err
	}
	g.listStore = listStore

	g.UpdateList(nil)

	img, err := gtk.ImageNewFromPixbuf(g.icon)
	if err != nil {
		return err
	}

	fileNameLabel, _ := gtk.LabelNew(fileLabelDefaultText)
	fileNameLabel.SetHAlign(gtk.ALIGN_START)

	grid, _ := gtk.GridNew()
	grid.SetBorderWidth(10)
	grid.SetColumnSpacing(10)
	grid.SetRowSpacing(10)
	grid.SetHExpand(true)
	grid.SetVExpand(true)
	grid.SetOrientation(gtk.ORIENTATION_VERTICAL)
	grid.Attach(img, 0, 0, 1, 3)
	grid.Attach(label, 1, 0, 1, 1)
	grid.Attach(treeView, 1, 1, 1, 1)
	grid.Attach(fileNameLabel, 1, 2, 1, 1)
	grid.Attach(signBtn, 1, 3, 1, 1)

	// file drop
	t_uri, _ := gtk.TargetEntryNew("text/uri-list", gtk.TARGET_OTHER_APP, 0)
	grid.DragDestSet(gtk.DEST_DEFAULT_ALL, []gtk.TargetEntry{*t_uri}, gdk.ACTION_COPY)
	grid.Connect("drag-data-received", func(l *gtk.Grid, ctx *gdk.DragContext, x int, y int, data *gtk.SelectionData, info uint, time uint) {
		defer func() {
			signBtn.SetSensitive(g.fileName != "" && g.certSerial != "")
		}()

		fileName := string(data.GetData())
		fileName = strings.TrimSpace(fileName)
		fileName, _ = url.PathUnescape(fileName)
		fileName = strings.TrimPrefix(fileName, "file://")
		_, err = os.Stat(fileName)

		g.log.Debug().Str("Filename", fileName).Msg("File dropped in window")
		if err == nil {
			g.fileName = fileName
		} else {
			g.fileName = ""
			g.ShowMessage("Can't open file "+fileName, "Error")
		}

		if g.fileName == "" {
			fileNameLabel.SetText(fileLabelDefaultText)
			return
		}

		fileNameLabel.SetText(g.fileName)
	})

	// cert select
	sel, err := treeView.GetSelection()
	if err != nil {
		g.log.Err(err).Msg("GetSelection failed")
		return err
	}
	sel.Connect("changed", func() {
		defer func() {
			signBtn.SetSensitive(g.fileName != "" && g.certSerial != "")
		}()

		certSerial := ""
		g.certSerial = ""

		if sel.CountSelectedRows() != 1 {
			// g.log.Error().Int("SelectedRows", sel.CountSelectedRows()).Msg("Unexpected selected rows count")
			return
		}

		_, treeiter, ok := sel.GetSelected()
		if !ok || treeiter == nil {
			g.log.Error().Msg("GetSelected failed")
			return
		}

		val, err := listStore.GetValue(treeiter, 0)
		if err != nil {
			g.log.Err(err).Msg("GetValue failed")
			return
		}

		certSerial, err = val.GetString()
		if err != nil {
			g.log.Err(err).Msg("GetString failed")
			return
		}

		if certSerial != "" {
			g.certSerial = certSerial
		}
	})

	// sign pdf
	signBtn.Connect("clicked", func() {
		if g.onFileSign != nil && g.fileName != "" && g.certSerial != "" {
			go func() {
				err := g.onFileSign(g.fileName, g.certSerial)
				g.fileName = ""
				glib.IdleAdd(func() bool {
					fileNameLabel.SetText(fileLabelDefaultText)
					signBtn.SetSensitive(false)
					return false
				})
				if err != nil {
					g.ShowMessage(err.Error(), "Error")
					return
				}
				g.ShowMessage("File signed", "Signed")
			}()
		}
	})

	win.Add(grid)
	win.ShowAll()
	return nil
}

// Add a column to the tree view (during the initialization of the tree view)
func (g *gui) createColumn(title string, id int) *gtk.TreeViewColumn {
	cellRenderer, err := gtk.CellRendererTextNew()
	if err != nil {
		g.log.Err(err).Msg("Unable to create text cell renderer")
		return nil
	}

	column, err := gtk.TreeViewColumnNewWithAttribute(title, cellRenderer, "text", id)
	if err != nil {
		g.log.Err(err).Msg("Unable to create cell column")
		return nil
	}

	return column
}

// Creates a tree view and the list store that holds its data
func (g *gui) setupTreeView() (*gtk.TreeView, *gtk.ListStore, error) {
	treeView, err := gtk.TreeViewNew()
	if err != nil {
		return nil, nil, err
	}

	treeView.AppendColumn(g.createColumn("Serial", COLUMN_SERIAL))
	treeView.AppendColumn(g.createColumn("Thumbprint", COLUMN_THUMB))
	treeView.AppendColumn(g.createColumn("Issued to", COLUMN_SUBJ))
	treeView.AppendColumn(g.createColumn("Valid till", COLUMN_TILL))

	// Creating a list store. This is what holds the data that will be shown on our tree view.
	listStore, err := gtk.ListStoreNew(glib.TYPE_STRING, glib.TYPE_STRING, glib.TYPE_STRING, glib.TYPE_STRING)
	if err != nil {
		return nil, nil, err
	}
	treeView.SetModel(listStore)

	return treeView, listStore, nil
}

// Append a row to the list store for the tree view
func (g *gui) addRow(cells []interface{}) error {
	if len(cells) != 4 {
		return model.ErrColumns
	}
	// Get an iterator for a new row at the end of the list store
	iter := g.listStore.Append()

	// Set the contents of the list store row that the iterator represents
	err := g.listStore.Set(iter,
		[]int{COLUMN_SERIAL, COLUMN_THUMB, COLUMN_SUBJ, COLUMN_TILL},
		cells)

	return err
}
