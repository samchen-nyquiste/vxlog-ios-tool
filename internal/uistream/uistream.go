// Package uistream defines the progress events that the extraction pipeline
// emits and the local web UI renders. Keeping the type here (rather than in the
// webui or active packages) lets the capture code report progress without
// importing the UI, and lets the UI render progress without importing the
// capture code.
//
// An Event never carries key material: only phase, counts and human-readable
// status. The actual keys are delivered once, as a file, through the web
// server's authenticated download endpoint.
package uistream

// Phase names the step the extraction is on. The web UI maps each to a line in
// its step list; unknown phases are shown verbatim so new phases degrade safely.
const (
	PhasePreparing     = "preparing"      // looking for the running WeChat account
	PhaseWaitingLogin  = "waiting_login"  // waiting for the user to quit & re-login WeChat
	PhaseAttached      = "attached"       // debugger attached to the (re)launched process
	PhaseCapturing     = "capturing"      // candidate keys are being observed
	PhaseVerifying     = "verifying"      // candidates are being checked against the databases
	PhaseScanningImage = "scanning_image" // scanning memory for the image-key uin
	PhaseDone          = "done"           // a usable result is ready for download
	PhaseError         = "error"          // the run failed; Message says why
)

// Event is one progress update. Fields are omitted when empty so the SSE
// payload stays small and carries nothing it does not need.
type Event struct {
	Phase string `json:"phase"`

	// Attach/capture detail.
	PID     uint32 `json:"pid,omitempty"`
	Arch    string `json:"arch,omitempty"`
	Pending bool   `json:"pending,omitempty"` // breakpoint not resolved yet (crypto lib still loading)
	Count   int    `json:"count,omitempty"`   // candidates captured so far, or db keys on done

	// Result summary (set on PhaseDone).
	DBKeys     int  `json:"db_keys,omitempty"`
	Unmatched  int  `json:"unmatched,omitempty"`
	Unreadable int  `json:"unreadable,omitempty"`
	ImageOK    bool `json:"image_ok,omitempty"`

	// Message carries extra human-readable context, and the reason on error.
	Message string `json:"message,omitempty"`
}

// Emit is a progress sink. A nil Emit is a no-op, so callers can always call it.
type Emit func(Event)

// Call sends e when the sink is non-nil.
func (f Emit) Call(e Event) {
	if f != nil {
		f(e)
	}
}
