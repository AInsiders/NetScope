package main

// On Linux the CLI argument --ids-log supplies the watched file. There is
// no desktop dependency for headless Linux hosts.
var nativeLogPicker func() (string, error)
