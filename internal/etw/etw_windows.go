// Package etw est un consommateur ETW temps réel générique, en Go pur
// (advapi32 via x/sys/windows, sans cgo). Il sert trois fois : capture
// PktMon, corrélation Kernel-Network et DNS-Client (cadrage §3 et §6).
package etw

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32           = windows.NewLazySystemDLL("advapi32.dll")
	procStartTraceW    = advapi32.NewProc("StartTraceW")
	procControlTraceW  = advapi32.NewProc("ControlTraceW")
	procEnableTraceEx2 = advapi32.NewProc("EnableTraceEx2")
	procOpenTraceW     = advapi32.NewProc("OpenTraceW")
	procProcessTrace   = advapi32.NewProc("ProcessTrace")
	procCloseTrace     = advapi32.NewProc("CloseTrace")
)

const (
	wnodeFlagTracedGUID        = 0x00020000
	eventTraceRealTimeMode     = 0x00000100
	processTraceModeRealTime   = 0x00000100
	processTraceModeEventRecrd = 0x10000000
	eventTraceControlQuery     = 0
	eventTraceControlStop      = 1
	eventControlEnable         = 1
	eventControlDisable        = 0
	invalidProcessTraceHandle  = ^uint64(0)
	errorAlreadyExists         = 183
	errorWMIInstanceNotFound   = 4201
	errorCtxClosed             = 1223 // ERROR_CANCELLED
)

// Niveaux ETW.
const (
	LevelCritical = 1
	LevelError    = 2
	LevelWarning  = 3
	LevelInfo     = 4
	LevelVerbose  = 5
)

type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

// eventTraceProperties suit EVENT_TRACE_PROPERTIES (120 octets en 64 bits).
type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type propsBuffer struct {
	props eventTraceProperties
	name  [1024]uint16
}

func newProps(name string) *propsBuffer {
	p := &propsBuffer{}
	p.props.Wnode.BufferSize = uint32(unsafe.Sizeof(*p))
	p.props.Wnode.Flags = wnodeFlagTracedGUID
	p.props.Wnode.ClientContext = 1 // QueryPerformanceCounter
	p.props.LogFileMode = eventTraceRealTimeMode
	p.props.BufferSize = 64 // Ko
	p.props.MinimumBuffers = 16
	p.props.MaximumBuffers = 64
	p.props.FlushTimer = 1
	p.props.LoggerNameOffset = uint32(unsafe.Offsetof(p.name))
	n, _ := windows.UTF16FromString(name)
	copy(p.name[:], n)
	return p
}

type eventTraceHeader struct {
	Size          uint16
	HeaderType    uint8
	MarkerFlags   uint8
	Version       uint32
	ThreadID      uint32
	ProcessID     uint32
	TimeStamp     int64
	GUID          windows.GUID
	ProcessorTime uint64
}

type eventTrace struct {
	Header           eventTraceHeader
	InstanceID       uint32
	ParentInstanceID uint32
	ParentGUID       windows.GUID
	MofData          uintptr
	MofLength        uint32
	ClientContext    uint32
}

type systemTime struct{ Y, M, DoW, D, H, Min, S, Ms uint16 }

type timeZoneInformation struct {
	Bias         int32
	StandardName [32]uint16
	StandardDate systemTime
	StandardBias int32
	DaylightName [32]uint16
	DaylightDate systemTime
	DaylightBias int32
}

type traceLogfileHeader struct {
	BufferSize         uint32
	Version            uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	LogInstanceGUID    windows.GUID
	LoggerName         uintptr
	LogFileName        uintptr
	TimeZone           timeZoneInformation
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

// eventTraceLogfile suit EVENT_TRACE_LOGFILEW (448 octets en 64 bits).
type eventTraceLogfile struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        eventTrace
	LogfileHeader       traceLogfileHeader
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	Context             uintptr
}

// EventDescriptor décrit un événement.
type EventDescriptor struct {
	ID      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

// EventHeader suit EVENT_HEADER.
type EventHeader struct {
	Size            uint16
	HeaderType      uint16
	Flags           uint16
	EventProperty   uint16
	ThreadID        uint32
	ProcessID       uint32
	TimeStamp       int64 // FILETIME (100 ns depuis 1601)
	ProviderID      windows.GUID
	EventDescriptor EventDescriptor
	ProcessorTime   uint64
	ActivityID      windows.GUID
}

// EventRecord suit EVENT_RECORD.
type EventRecord struct {
	EventHeader       EventHeader
	ProcessorNumber   uint8
	Alignment         uint8
	LoggerID          uint16
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          unsafe.Pointer
	UserContext       uintptr
}

// Data renvoie les données utilisateur (valables pendant le rappel seulement).
func (r *EventRecord) Data() []byte {
	if r.UserData == nil || r.UserDataLength == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(r.UserData), r.UserDataLength)
}

// Provider est un fournisseur à activer dans la session.
type Provider struct {
	GUID     windows.GUID
	Level    uint8
	MatchAny uint64
}

// Session est une session ETW temps réel avec son consommateur.
type Session struct {
	name    string
	handle  uint64
	trace   uint64
	props   *propsBuffer
	provs   []Provider
	cb      func(*EventRecord)
	id      uintptr
	done    chan struct{}
	closed  atomic.Bool
	lost    atomic.Uint64
	procErr error
}

var (
	registry   sync.Map // id → *Session
	nextID     atomic.Uintptr
	callbackFn = windows.NewCallback(func(r *EventRecord) uintptr {
		if s, ok := registry.Load(r.UserContext); ok {
			ss := s.(*Session)
			if !ss.closed.Load() {
				ss.cb(r)
			}
		}
		return 0
	})
)

// ParseGUID lit un GUID « {xxxxxxxx-…} ».
func ParseGUID(s string) windows.GUID {
	g, err := windows.GUIDFromString(s)
	if err != nil {
		panic(err)
	}
	return g
}

// Exists indique si une session ETW de ce nom tourne déjà.
func Exists(name string) bool {
	p := newProps(name)
	n, _ := windows.UTF16PtrFromString(name)
	r, _, _ := procControlTraceW.Call(0, uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&p.props)), eventTraceControlQuery)
	return r == 0
}

// Stop arrête une session existante (sans erreur si elle n'existe pas).
func Stop(name string) error {
	p := newProps(name)
	n, _ := windows.UTF16PtrFromString(name)
	r, _, _ := procControlTraceW.Call(0, uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&p.props)), eventTraceControlStop)
	if r != 0 && r != errorWMIInstanceNotFound {
		return windows.Errno(r)
	}
	return nil
}

// Start crée la session name, active les fournisseurs et lance la
// consommation dans un goroutine. cb est appelé pour chaque événement depuis
// le thread de ProcessTrace : il doit être rapide et copier ce qu'il garde.
// Une session laissée par une exécution précédente (même nom) est arrêtée.
func Start(name string, provs []Provider, cb func(*EventRecord)) (*Session, error) {
	s := &Session{name: name, provs: provs, cb: cb, done: make(chan struct{})}
	s.props = newProps(name)
	n, _ := windows.UTF16PtrFromString(name)
	r, _, _ := procStartTraceW.Call(uintptr(unsafe.Pointer(&s.handle)), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&s.props.props)))
	if r == errorAlreadyExists {
		_ = Stop(name)
		s.props = newProps(name)
		r, _, _ = procStartTraceW.Call(uintptr(unsafe.Pointer(&s.handle)), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&s.props.props)))
	}
	if r != 0 {
		return nil, fmt.Errorf("StartTrace %s : %w", name, windows.Errno(r))
	}
	for _, p := range provs {
		g := p.GUID
		lvl := p.Level
		if lvl == 0 {
			lvl = LevelVerbose
		}
		r, _, _ := procEnableTraceEx2.Call(uintptr(s.handle), uintptr(unsafe.Pointer(&g)), eventControlEnable,
			uintptr(lvl), uintptr(p.MatchAny), 0, 0, 0)
		if r != 0 {
			_ = s.stopSession()
			return nil, fmt.Errorf("EnableTraceEx2 %s : %w", g.String(), windows.Errno(r))
		}
	}
	s.id = nextID.Add(1)
	registry.Store(s.id, s)
	lf := &eventTraceLogfile{
		LoggerName:          n,
		ProcessTraceMode:    processTraceModeRealTime | processTraceModeEventRecrd,
		EventRecordCallback: callbackFn,
		Context:             s.id,
	}
	h, _, err := procOpenTraceW.Call(uintptr(unsafe.Pointer(lf)))
	if uint64(h) == invalidProcessTraceHandle {
		registry.Delete(s.id)
		_ = s.stopSession()
		return nil, fmt.Errorf("OpenTrace %s : %w", name, err)
	}
	s.trace = uint64(h)
	go func() {
		defer close(s.done)
		t := s.trace
		r, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&t)), 1, 0, 0)
		if r != 0 && r != errorCtxClosed && !s.closed.Load() {
			s.procErr = windows.Errno(r)
		}
	}()
	return s, nil
}

func (s *Session) stopSession() error {
	for _, p := range s.provs {
		g := p.GUID
		procEnableTraceEx2.Call(uintptr(s.handle), uintptr(unsafe.Pointer(&g)), eventControlDisable, 0, 0, 0, 0, 0)
	}
	p := newProps(s.name)
	r, _, _ := procControlTraceW.Call(uintptr(s.handle), 0, uintptr(unsafe.Pointer(&p.props)), eventTraceControlStop)
	if r != 0 && r != errorWMIInstanceNotFound {
		return windows.Errno(r)
	}
	s.lost.Store(uint64(p.props.EventsLost) + uint64(p.props.RealTimeBuffersLost))
	return nil
}

// Lost renvoie les événements perdus par ETW (connu après Close).
func (s *Session) Lost() uint64 { return s.lost.Load() }

// Err renvoie l'erreur de ProcessTrace, le cas échéant.
func (s *Session) Err() error { return s.procErr }

// Close arrête la session et attend la fin du consommateur.
func (s *Session) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	err := s.stopSession()
	procCloseTrace.Call(uintptr(s.trace))
	<-s.done
	registry.Delete(s.id)
	return err
}

// ErrNotAdmin signale l'absence de droits administrateur.
var ErrNotAdmin = errors.New("ETW : droits administrateur requis")

// Vérifications de disposition mémoire à la compilation (64 bits) : une
// erreur ici signifie qu'une structure ne correspond plus à celle de Windows.
var (
	_ [448 - unsafe.Sizeof(eventTraceLogfile{})]byte
	_ [unsafe.Sizeof(eventTraceLogfile{}) - 448]byte
	_ [120 - unsafe.Sizeof(eventTraceProperties{})]byte
	_ [unsafe.Sizeof(eventTraceProperties{}) - 120]byte
	_ [112 - unsafe.Sizeof(EventRecord{})]byte
	_ [unsafe.Sizeof(EventRecord{}) - 112]byte
	_ [80 - unsafe.Sizeof(EventHeader{})]byte
	_ [unsafe.Sizeof(EventHeader{}) - 80]byte
)
