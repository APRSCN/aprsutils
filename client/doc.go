// Package client implements TCP APRS-IS sessions and UDP packet submission.
//
// ConnectContext binds dialling, login, reception and retries to the supplied
// context. TCP becomes ready only after a valid matching logresp; an initial
// failure is terminal for that Client. Close interrupts I/O without waiting,
// and Wait joins the owned workers after final disconnection or Close.
//
// Packet handlers run in the receive worker and may Close but must not Wait
// on their own Client. Traffic observers run on the I/O paths and must not
// call Client methods. Both callbacks must return promptly.
package client
