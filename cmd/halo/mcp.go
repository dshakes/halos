package main

import (
	"fmt"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"

	"github.com/dshakes/halos/internal/mcpserver"
)

func (a *app) cmdMCP() *cobra.Command {
	c := &cobra.Command{Use: "mcp", Short: "Model Context Protocol server for agents"}
	var dir, schemaDir, server, roiIDs, roiStore string
	var writes, adminRead bool
	var ch clickhouseFlags
	var fg forgeFlags
	serve := &cobra.Command{
		Use:   "serve",
		Short: "Serve Halos tools, resources and prompts over stdio MCP",
		Long: "Serve Halos over stdio MCP. Read-only tools are always on. --allow-writes adds experiment " +
			"and proposal tools (dry_run by default, reason required). --server (or HALO_SERVER) plus HALO_TOKEN (an admin service-account token) or an admin HALO_SESSION " +
			"enables the fleet tools (kill switch, audit, devices). --admin-read lets admin_plan read the vendor consoles with " +
			"HALO_MCP_ADMIN_<VENDOR>_TOKEN; without it admin_plan renders from policy only. --roi-identities enables roi_report (delivery ROI, read-only). Proposal PRs/MRs go to GitHub (gh CLI or API) or GitLab per --forge. No tool publishes releases, retags rings, merges or pushes.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			o := mcpserver.Options{PolicyDir: dir, AllowWrites: writes, SchemaDir: schemaDir, Version: version, Server: server, AdminRead: adminRead,
				ROIIdentities: roiIDs, ROIStore: roiStore}
			if ch.url != "" {
				o.ClickHouse = ch.client()
			}
			s, err := mcpserver.New(o)
			if err != nil {
				return err
			}
			// stdout is the protocol channel; all logging goes to stderr.
			fmt.Fprintf(os.Stderr, "halo mcp: serving %s (writes=%t)\n", dir, writes)
			return s.Run(cmd.Context(), &mcp.StdioTransport{})
		},
	}
	serve.Flags().StringVar(&dir, "policy-dir", ".", "policy repo directory")
	serve.Flags().BoolVar(&writes, "allow-writes", false, "expose write tools (experiment status, promotion/rollback proposals)")
	serve.Flags().BoolVar(&adminRead, "admin-read", false, "let admin_plan read the live vendor consoles with HALO_MCP_ADMIN_<VENDOR>_TOKEN (default: render from policy only)")
	serve.Flags().StringVar(&schemaDir, "schema-dir", "", "JSON Schema directory (default: auto-detect)")
	serve.Flags().StringVar(&server, "server", "", "halo-server base URL for the fleet tools (or HALO_SERVER); admin credential from HALO_TOKEN or HALO_SESSION")
	serve.Flags().StringVar(&ch.url, "clickhouse", "", "ClickHouse HTTP URL; enables analyze_experiment")
	serve.Flags().StringVar(&ch.db, "database", "", "ClickHouse database")
	serve.Flags().StringVar(&ch.user, "user", "", "ClickHouse user (password from HALO_CLICKHOUSE_PASSWORD)")
	serve.Flags().StringVar(&roiIDs, "roi-identities", "", "identity roster CSV (login,subject[,groups][,kind]); enables roi_report and the ROI section of promotion PRs")
	serve.Flags().StringVar(&roiStore, "roi-store", "", "local JSONL store of PR outcomes (halo roi ingest --store); default: ClickHouse")
	fg.add(serve)
	c.AddCommand(serve, a.cmdMCPRegistry(), a.cmdMCPToken(), a.cmdMCPTools())
	return c
}
