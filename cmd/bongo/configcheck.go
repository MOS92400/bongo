package main

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/bongo-project/bongo/internal/config"
)

var configCheckFile string

// deprecatedLookup is config.DeprecatedIn; tests swap it to inject entries.
var deprecatedLookup = config.DeprecatedIn

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Inspect the configuration file",
}

var configCheckCmd = &cobra.Command{
	Use:   "check",
	Short: "Validate the configuration file and report deprecated keys",
	Long: "Loads the configuration file the way `bongo serve` does (same discovery, BONGO_*\n" +
		"overrides and validation), prints the file used, the validation error if any and\n" +
		"every deprecated key with its replacement. It opens no data directory and starts\n" +
		"no listener. No configuration value is printed. Exit status 0 when the\n" +
		"configuration is valid (deprecated keys are warnings), 1 when it is not.",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, _ []string) error {
		v := viper.New()
		if configCheckFile != "" {
			v.Set("config", configCheckFile)
		}
		return runConfigCheck(cmd.OutOrStdout(), v)
	},
}

// runConfigCheck is the body of `bongo config check`.
func runConfigCheck(out io.Writer, v *viper.Viper) error {
	_, configFile, _, fileKeys, err := loadServeConfigKeys(v)
	if err != nil {
		// Validate messages do not quote values; the error is the one serve
		// would refuse with. Deprecated keys are reported once the file is valid.
		if configFile != "" {
			fmt.Fprintf(out, "config file: %s\n", configFile)
		}
		return err
	}
	if configFile != "" {
		fmt.Fprintf(out, "config file: %s\n", configFile)
	} else {
		fmt.Fprintln(out, "no config file found, using defaults")
	}
	for _, d := range deprecatedLookup(fileKeys) {
		fmt.Fprintf(out, "deprecated: %s (since %s): %s\n", d.Key, d.Since, d.Advice())
	}
	fmt.Fprintln(out, "config valid")
	return nil
}

// logDeprecatedKeys logs one WARN per deprecated key the file sets. It names
// the key and its advice, never a value.
func logDeprecatedKeys(logger *slog.Logger, fileKeys config.FileKeys) {
	logDeprecatedFrom(logger, deprecatedLookup(fileKeys))
}

func logDeprecatedFrom(logger *slog.Logger, ds []config.Deprecation) {
	for _, d := range ds {
		logger.Warn("deprecated config key",
			"key", d.Key,
			"since", d.Since,
			"advice", d.Advice(),
			"removal", "no earlier than 2.0",
		)
	}
}

func init() {
	configCheckCmd.Flags().StringVarP(&configCheckFile, "config", "c", "", "configuration file (default: the usual discovery)")
	configCmd.AddCommand(configCheckCmd)
	rootCmd.AddCommand(configCmd)
}
