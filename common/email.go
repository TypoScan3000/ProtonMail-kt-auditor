// Package common offers util helper functions.
package common

import (
	"bytes"
	"fmt"
	"net/smtp"
)

// MailConfig represents a config for sending a
// mail via an smtp host.
type MailConfig struct {
	From     string `json:"From"`
	Password string `json:"Password"`
	Host     string `json:"Host"`
	Port     int    `json:"Port"`
}

// SendEmail sends a mail to email address to with a subject and a content.
func (c *MailConfig) SendEmail(to string, subject string, content string) error {
	auth := smtp.PlainAuth("", c.From, c.Password, c.Host)
	messageBuffer := bytes.NewBuffer(nil)
	fmt.Fprintf(messageBuffer, "From: %s\n", c.From)
	fmt.Fprintf(messageBuffer, "To: %s\n", to)
	fmt.Fprintf(messageBuffer, "Subject: %s\n\n", subject)
	fmt.Fprintf(messageBuffer, "%s", content)
	err := smtp.SendMail(fmt.Sprintf("%s:%d", c.Host, c.Port), auth, c.From, []string{to}, messageBuffer.Bytes())
	if err != nil {
		return err
	}
	return nil
}
