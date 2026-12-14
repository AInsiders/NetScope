package main

import "os"

func openAlertLog(path string) (*os.File, error) { return os.Open(path) }
