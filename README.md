# Proton Key Transparency Auditing Server

The Proton Key Transparency Auditing Server (KtAuditor) is a monitoring tool designed to examine certificate transparency logs for key transparency epoch certificates. The KtAuditor ensures that these certificates adhere to the observed key transparency state and validates the kt state trees for each epoch.

## Start Monitoring

The KtAuditor currently supports the following backends for polling kt certificates from the [certificate transparency logs](https://certificate.transparency.dev/):

* [crt.sh](https://crt.sh/)
* [certspotter](https://github.com/SSLMate/certspotter)

Run the KtAuditor with certspotter:

1. Install the certspotter and the kt monitor command.
   ```
   scripts/install.sh
   ```

2. (Optional) Select the ct logs to monitor by creating a `logs.json` file in the `scripts` folder (See [template](scripts/<template>-logs.json)).
   
3. (Optional) Configure and email server to use to notify kt errors via mail by creating a `email-config.json` file in the (See [template](scripts/<template>-email-config.json)).

4. Run the certspotter command.
   ```
   scripts/run-certspotter.sh
   ```
   
5. Run the KtAuditor command and optionally set an email to send to.
   ```
   scripts/run-ktauditor-certspotter.sh "tosend@mail.mail"
   ```

Run the KtAuditor with crt.sh:

1. Install the kt monitor command.
   ```
   scripts/install.sh
   ```

2. (Optional) Configure and email server to use to notify kt errors via mail by creating a `email-config.json` file in the (See [template](scripts/<template>-email-config.json)).

3. Run the KtAuditor command, define on which epoch the monitor should start (if no state), and optionally set an email to send to.
   ```
   scripts/run-ktauditor-crtsh.sh 1 "tosend@mail.mail"
   ```

Run the KtAuditor with docker:
   ```
   docker build -t ktauditor .
   docker run -t ktauditor -e KTAUDITOR_MAIL_TO="tosend@mail.mail"
   ```
