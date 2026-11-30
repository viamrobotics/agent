// Package agent contains the public interfaces, functions, consts, and vars for the viam-server agent.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	errw "github.com/pkg/errors"
	"github.com/tidwall/jsonc"
	"github.com/viamrobotics/agent/subsystems/networking"
	"github.com/viamrobotics/agent/subsystems/syscfg"
	"github.com/viamrobotics/agent/subsystems/viamserver"
	"github.com/viamrobotics/agent/utils"
	pb "go.viam.com/api/app/agent/v1"
	apppb "go.viam.com/api/app/v1"
	"go.viam.com/rdk/logging"
	goutils "go.viam.com/utils"
	"go.viam.com/utils/grpchelpers"
	"go.viam.com/utils/rpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/protobuf/types/known/durationpb"
)

const (
	// The minimal (and default) interval for checking for config updates via DeviceAgentConfig.
	minimalDeviceAgentConfigCheckInterval = time.Second * 5
	// The minimal (and default) interval for checking whether agent needs to be restarted.
	minimalNeedsRestartCheckInterval = time.Second * 1
	// How often to check whether an OS reboot is pending and the maintenance window is open.
	osRebootCheckInterval = time.Minute

	defaultNetworkTimeout = time.Second * 15
	// stopAllTimeout must be lower than systemd subsystems/viamagent/viam-agent.service timeout of 4mins
	// and higher than subsystems/viamserver/viamserver.go timeout of 2mins.
	stopAllTimeout = time.Minute * 3
	SubsystemName  = "viam-agent"
)

// viamServerSubsystem is the subset of *viamserver.Subsystem that Manager uses.
// Defined here so tests can inject a fake.
type viamServerSubsystem interface {
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
	Update(ctx context.Context, cfg utils.AgentConfig) (needRestart bool)
	RestartAllowed(ctx context.Context) bool
	DoesNotHandleNeedsRestart() bool
	MarkAppTriggeredRestart()
	SetNextStopReason(reason string)
	Uptime() *durationpb.Duration
}

// Manager is the core of the agent process, and maintains the list of subsystems, as well as cloud connection.
type Manager struct {
	activeBackgroundWorkers sync.WaitGroup

	connMu      sync.RWMutex
	conn        rpc.ClientConn
	cloudConfig *logging.CloudConfig

	logger      logging.Logger
	registry    *logging.Registry
	netAppender *logging.NetAppender

	cfgMu sync.RWMutex
	cfg   utils.AgentConfig
	// agentConfigRevision is the latest DeviceAgentConfigResponse.Revision; forcedAgentConfigRevision
	// is .ForcedRevision. When both are non-empty and equal, the next restart decision bypasses the
	// maintenance window (restartAllowed returns true without consulting viam-server). Guarded by cfgMu.
	agentConfigRevision       string
	forcedAgentConfigRevision string

	// also guarded by cfgMu
	viamAgentNeedsRestart  bool
	viamServerNeedsRestart bool
	globalCancel           context.CancelFunc

	viamServer viamServerSubsystem
	networking *networking.Subsystem
	sysConfig  *syscfg.Subsystem

	cache *VersionCache

	// agentStartTime records when this viam-agent process started.
	// Set once in NewManager and never mutated.
	agentStartTime time.Time
}

// NewManager returns a new Manager.
func NewManager(
	ctx context.Context,
	logger logging.Logger,
	registry *logging.Registry,
	cfg utils.AgentConfig,
	globalCancel context.CancelFunc,
) *Manager {
	cache := NewVersionCache(logger)
	manager := &Manager{
		logger:       logger,
		registry:     registry,
		cfg:          cfg,
		globalCancel: globalCancel,

		viamServer:     viamserver.New(ctx, logger, cfg, cache.ViamServerVersion),
		networking:     networking.New(ctx, logger, cfg),
		cache:          cache,
		agentStartTime: time.Now(),
	}

	preexistingProcesses := manager.findPreexistingViamServerProcesses(ctx)
	if len(preexistingProcesses) > 0 {
		logger.Warnw(
			"found process(es) from before agent startup still running; will log every minute while they remain",
			"processes", preexistingProcesses,
		)
		manager.activeBackgroundWorkers.Go(func() {
			defer utils.Recover(manager.logger, nil)

			remaining := preexistingProcesses
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					var stillRunning []utils.Process
					for _, proc := range remaining {
						if utils.IsProcessAlive(proc.PID) {
							stillRunning = append(stillRunning, proc)
						}
					}
					if len(stillRunning) == 0 {
						manager.logger.Info("all process(es) from before agent startup have exited")
						return
					}
					manager.logger.Warnw("process(es) from before agent startup are still running",
						"processes", stillRunning)
					remaining = stillRunning
				}
			}
		})
	}

	manager.setDebug(cfg.AdvancedSettings.Debug.Get())
	manager.applyLogDeduplication(cfg)
	manager.sysConfig = syscfg.New(
		ctx,
		logger,
		cfg,
		manager.GetNetAppender,
		true, /* should forward recent systemd agent logs */
		manager.viamServer.RestartAllowed,
	)

	return manager
}

func (m *Manager) LoadAppConfig() error {
	m.connMu.Lock()
	defer m.connMu.Unlock()

	m.logger.Debugf("loading config: %s", utils.AppConfigFilePath)

	b, err := os.ReadFile(utils.AppConfigFilePath)
	if err != nil {
		return errw.Wrap(err, "reading config file")
	}

	var cfg map[string]interface{}
	err = json.Unmarshal(jsonc.ToJSON(b), &cfg)
	if err != nil {
		return errw.Wrap(err, "parsing config file")
	}

	cloud, ok := cfg["cloud"].(map[string]interface{})
	if !ok {
		return errw.New("no cloud section in local config file")
	}

	appAddress, ok := cloud["app_address"].(string)
	if !ok || appAddress == "" {
		return errw.New("field 'app_address' in cloud config must be a non-empty string")
	}

	id, ok := cloud["id"].(string)
	if !ok || id == "" {
		return errw.New("field 'id' in cloud config must be a non-empty string")
	}

	cloudCreds, err := utils.ParseCloudCreds(cloud)
	if err != nil {
		return err
	}

	m.cloudConfig = &logging.CloudConfig{
		AppAddress: appAddress,
		ID:         id,
		CloudCred:  cloudCreds,
	}

	return nil
}

// CreateNetAppender creates or replaces m.netAppender. Must be called after config is loaded.
func (m *Manager) CreateNetAppender() (*logging.NetAppender, error) {
	m.connMu.Lock()
	defer m.connMu.Unlock()
	if m.cloudConfig == nil {
		return nil, errors.New("can't create NetAppender before config has been loaded")
	}
	if m.netAppender != nil {
		m.logger.Warn("m.netAppender already exists, replacing")
	}
	var err error
	m.netAppender, err = logging.NewNetAppender(
		m.cloudConfig,
		nil,
		true,
		m.logger.Sublogger("NetAppender"),
	)
	return m.netAppender, err
}

// GetNetAppender is a somewhat ugly workaround to pass the (constructed later) netAppender to the syscfg subsystem.
func (m *Manager) GetNetAppender() logging.Appender {
	m.connMu.RLock()
	defer m.connMu.RUnlock()
	return m.netAppender
}

// StartNetworking may be called early in startup when no cloud connectivity is configured.
func (m *Manager) StartNetworking(ctx context.Context) error {
	defer utils.Recover(m.logger, nil)
	return m.networking.Start(ctx)
}

// SelfUpdate is called early in startup to update the viam-agent subsystem before any other work is started.
func (m *Manager) SelfUpdate(ctx context.Context) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}

	_, err := m.GetConfig(ctx)
	if err != nil {
		return false, err
	}

	m.cfgMu.RLock()
	blockOnLowDisk := m.cfg.AdvancedSettings.GetBlockDownloadsOnLowDisk()
	m.cfgMu.RUnlock()

	needRestart, err := m.cache.UpdateBinary(ctx, SubsystemName, blockOnLowDisk)
	if err != nil {
		return false, err
	}

	if needRestart {
		return InstallNewVersion(ctx, m.logger)
	}
	return false, err
}

// SubsystemUpdates checks for updates to configured subsystems and restarts them as needed.
func (m *Manager) SubsystemUpdates(ctx context.Context) {
	defer utils.Recover(m.logger, nil)
	if ctx.Err() != nil {
		return
	}

	m.cfgMu.Lock()
	defer m.cfgMu.Unlock()

	blockOnLowDisk := m.cfg.AdvancedSettings.GetBlockDownloadsOnLowDisk()

	// Agent
	needRestart, err := m.cache.UpdateBinary(ctx, SubsystemName, blockOnLowDisk)
	if err != nil {
		m.logger.Warn(err)
	}
	// if running locally (not via systemd), download but don't install & exit
	if needRestart {
		if utils.IsRunningLocally {
			m.logger.Info("Agent is running locally. Downloaded latest update to version cache, but skipping install.")
		} else {
			_, err := InstallNewVersion(ctx, m.logger)
			if err != nil {
				m.logger.Warnw("Error running install of new agent version", "error", err)
			}
			m.viamAgentNeedsRestart = true
		}
	}

	// Viam Server
	if m.cfg.AdvancedSettings.GetDisableViamServer() {
		m.viamServer.SetNextStopReason("disabled")
		if err := m.viamServer.Stop(ctx); err != nil {
			m.logger.Warn(err)
		}
		if m.viamAgentNeedsRestart {
			m.Exit(fmt.Sprintf("A new version of %s has been installed", SubsystemName), "agent_update")
			return
		}
	} else {
		needRestart, err := m.cache.UpdateBinary(ctx, viamserver.SubsysName, blockOnLowDisk)
		if err != nil {
			m.logger.Warn(err)
		}
		m.viamServerNeedsRestart = m.viamServerNeedsRestart || needRestart

		needRestartConfigChange := m.viamServer.Update(ctx, m.cfg)
		m.viamServerNeedsRestart = m.viamServerNeedsRestart || needRestartConfigChange

		if m.viamServerNeedsRestart || m.viamAgentNeedsRestart {
			// If ctx is canceled (e.g. on macOS, launchd bootout cancels ctx before we
			// reach this block), we know the agent is shutting down — skip RestartAllowed
			// and stop viam-server unconditionally. Otherwise, defer to RestartAllowed.
			if ctx.Err() != nil || m.restartAllowed(ctx) {
				stopCtx, cancel := context.WithTimeout(context.Background(), stopAllTimeout)
				defer cancel()
				if ctx.Err() != nil {
					m.logger.Infof("agent shutting down; stopping %s before exit", viamserver.SubsysName)
				} else {
					m.logger.Infof("%s has allowed a restart; will restart", viamserver.SubsysName)
				}

				switch {
				case ctx.Err() != nil:
					m.viamServer.SetNextStopReason("agent_shutdown")
				case needRestart:
					m.viamServer.SetNextStopReason("update")
				case needRestartConfigChange:
					m.viamServer.SetNextStopReason("config_change")
				case m.viamAgentNeedsRestart:
					m.viamServer.SetNextStopReason("agent_update")
				default:
					m.viamServer.SetNextStopReason("restart")
				}
				if err := m.viamServer.Stop(stopCtx); err != nil {
					m.logger.Warn(err)
				} else {
					m.viamServerNeedsRestart = false
				}
				if m.viamAgentNeedsRestart {
					m.Exit(fmt.Sprintf("A new version of %s has been installed", SubsystemName), "agent_update")
					return
				}
			} else {
				m.logger.Warnf("%s has NOT allowed a restart; will NOT restart", viamserver.SubsysName)
			}
		}
		if !m.viamServerNeedsRestart {
			m.cache.MarkViamServerRunningVersion()
		}
		if err := m.viamServer.Start(ctx); err != nil {
			m.logger.Warn(err)
		}
	}

	// System Configuration
	if m.cfg.AdvancedSettings.GetDisableSystemConfiguration() {
		if err := m.sysConfig.Stop(ctx); err != nil {
			m.logger.Warn(err)
		}
	} else {
		needRestart = m.sysConfig.Update(ctx, m.cfg)
		if needRestart {
			if err := m.sysConfig.Stop(ctx); err != nil {
				m.logger.Warn(err)
			}
		}
		if err := m.sysConfig.Start(ctx); err != nil {
			m.logger.Warn(err)
		}
	}

	// Network
	if m.cfg.AdvancedSettings.GetDisableNetworkConfiguration() {
		if err := m.networking.Stop(ctx); err != nil {
			m.logger.Warn(err)
		}
	} else {
		needRestart = m.networking.Update(ctx, m.cfg)
		if needRestart {
			if err := m.networking.Stop(ctx); err != nil {
				m.logger.Warn(err)
			}
		}
		if err := m.networking.Start(ctx); err != nil {
			m.logger.Warn(err)
		}
	}
	m.cache.CleanCache(ctx)
}

// CheckUpdates retrieves an updated config from the cloud, and then passes it to SubsystemUpdates().
func (m *Manager) CheckUpdates(ctx context.Context) time.Duration {
	defer utils.Recover(m.logger, nil)
	m.logger.Debug("Checking cloud for device agent config updates")
	deviceAgentConfigCheckInterval, err := m.GetConfig(ctx)

	if deviceAgentConfigCheckInterval < minimalDeviceAgentConfigCheckInterval {
		deviceAgentConfigCheckInterval = minimalDeviceAgentConfigCheckInterval
	}

	// randomly fuzz the interval by +/- 5%
	deviceAgentConfigCheckInterval = utils.FuzzTime(deviceAgentConfigCheckInterval, 0.05)

	// we already log in all error cases inside GetConfig, so
	// no need to log again.
	if err != nil {
		return deviceAgentConfigCheckInterval
	}

	// update and (re)start subsystems
	m.SubsystemUpdates(ctx)

	return deviceAgentConfigCheckInterval
}

func (m *Manager) setDebug(debug bool) {
	if debug {
		m.logger.SetLevel(logging.DEBUG)
	} else {
		m.logger.SetLevel(logging.INFO)
	}
}

// applyLogDeduplication enables or disables noisy-log deduplication on the logger
// registry based on the agent config, mirroring how the rdk does it. Deduplication is
// enabled by default and only disabled when disable_log_deduplication is set.
//
// Note that the config value is a "disable" while the registry value is an "enable".
// This is by design to make configuration easier for users and predicates easier for
// developers respectively. Due to this, the conditional below to check for a diff looks
// odd.
func (m *Manager) applyLogDeduplication(cfg utils.AgentConfig) {
	if m.registry == nil {
		return
	}
	shouldDisable := cfg.AdvancedSettings.GetDisableLogDeduplication() // unset tribool returns false here
	isDisabled := !m.registry.DeduplicateLogs.Load()
	if shouldDisable != isDisabled {
		state := "enabled"
		if shouldDisable {
			state = "disabled"
		}
		m.registry.DeduplicateLogs.Store(!shouldDisable)
		m.logger.Infof("Noisy log deduplication is now %s", state)
	}
}

// SubsystemHealthChecks makes sure all subsystems are responding, and restarts them if not.
func (m *Manager) SubsystemHealthChecks(ctx context.Context) {
	defer utils.Recover(m.logger, nil)
	if ctx.Err() != nil {
		return
	}
	m.logger.Debug("Starting health checks for all subsystems")

	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()

	// Start each of the three subsystems if not disabled; each implementation should return
	// near-instantly if already started. Run health checks for syscfg and networking and
	// restart upon failure. The ordering of subsystem starts is significant here.
	if !m.cfg.AdvancedSettings.GetDisableViamServer() {
		m.startAndHealthCheck(ctx, "viam-server", m.viamServer.Start, m.viamServer.Stop, nil)
	}
	if !m.cfg.AdvancedSettings.GetDisableSystemConfiguration() {
		m.startAndHealthCheck(ctx, "sysconfig", m.sysConfig.Start, m.sysConfig.Stop, m.sysConfig.HealthCheck)
	}
	if !m.cfg.AdvancedSettings.GetDisableNetworkConfiguration() {
		m.startAndHealthCheck(ctx, "networking", m.networking.Start, m.networking.Stop, m.networking.HealthCheck)
	}
}

func (m *Manager) startAndHealthCheck(ctx context.Context, subsysName string, start, stop, healthCheck func(context.Context) error) {
	if ctx.Err() != nil {
		return
	}

	if err := start(ctx); err != nil {
		m.logger.Warn(err)
	}

	if healthCheck == nil {
		return
	}

	ctxTimeout, cancelFunc := context.WithTimeout(ctx, time.Second*15)
	defer cancelFunc()
	if err := healthCheck(ctxTimeout); err != nil {
		if ctx.Err() != nil {
			return
		}
		m.logger.Errorw(
			"Subsystem healthcheck failed, subsystem will be shut down",
			"subsystem", subsysName,
			"err", err,
		)
		if err := stop(ctx); err != nil {
			m.logger.Warn(errw.Wrapf(err, "stopping %s subsystem", subsysName))
		}
		if ctx.Err() != nil {
			return
		}

		if err := start(ctx); err != nil {
			m.logger.Warn(errw.Wrapf(err, "restarting %s subsystem", subsysName))
		}
	} else {
		m.logger.Debugf("Subsystem healthcheck succeeded for %s", subsysName)
	}
}

// CheckIfNeedsRestart returns the check restart interval and whether the agent (and
// therefore all its subsystems) has been forcibly restarted by app.
func (m *Manager) CheckIfNeedsRestart(ctx context.Context) (time.Duration, bool) {
	m.logger.Debug("Checking cloud for forced restarts")
	if m.cloudConfig == nil {
		m.logger.Warn("can't CheckIfNeedsRestart until successful config load")
		return minimalNeedsRestartCheckInterval, false
	}

	// Only continue this check if viam-server does not handle restart checking itself
	// (return early if viamserver _does_ handle restart checking).
	if !m.viamServer.DoesNotHandleNeedsRestart() {
		return minimalNeedsRestartCheckInterval, false
	}

	m.logger.Debug("Checking cloud for forced restarts")
	timeoutCtx, cancelFunc := context.WithTimeout(ctx, defaultNetworkTimeout)
	defer cancelFunc()

	if err := m.dial(timeoutCtx); err != nil {
		m.logger.Warn(errw.Wrapf(err, "dialing to check if restart needed"))
		return minimalNeedsRestartCheckInterval, false
	}

	if maybeOffline(m.conn) {
		return minimalNeedsRestartCheckInterval, false
	}
	robotServiceClient := apppb.NewRobotServiceClient(m.conn)
	req := &apppb.NeedsRestartRequest{Id: m.cloudConfig.ID}
	res, err := robotServiceClient.NeedsRestart(timeoutCtx, req)
	if err != nil {
		m.logger.Warn(errw.Wrapf(err, "checking if restart needed"))
		return minimalNeedsRestartCheckInterval, false
	}

	return res.GetRestartCheckInterval().AsDuration(), res.GetMustRestart()
}

// CloseAll stops all subsystems and closes the cloud connection.
func (m *Manager) CloseAll() {
	ctx, cancel := context.WithCancel(context.Background())

	// Use a slow goroutine watcher to log and continue if shutdown is taking too long.
	slowWatcher, slowWatcherCancel := goutils.SlowGoroutineWatcher(
		stopAllTimeout,
		fmt.Sprintf("Viam agent subsystems and/or background workers failed to shut down within %v", stopAllTimeout),
		m.logger,
	)

	slowTicker := time.NewTicker(10 * time.Second)
	defer slowTicker.Stop()

	shutdownStarted := time.Now()
	m.logger.Activity("shutdown", "start",
		"pid", os.Getpid(),
		"version", utils.GetVersion(),
		"git_rev", utils.GetRevision(),
	)

	goutils.PanicCapturingGo(func() {
		defer slowWatcherCancel()
		defer cancel()

		// Stop all three subsystems. The ordering is significant here.
		m.viamServer.SetNextStopReason("agent_shutdown")
		// success is recorded by the viam-server stop activity event
		if err := m.viamServer.Stop(ctx); err != nil {
			m.logger.Warn(err)
		}
		if err := m.sysConfig.Stop(ctx); err != nil {
			m.logger.Warn(err)
		} else {
			m.logger.Infof("Subsystem %s shut down successfully", syscfg.SubsysName)
		}
		if err := m.networking.Stop(ctx); err != nil {
			m.logger.Warn(err)
		} else {
			m.logger.Infof("Subsystem %s shut down successfully", networking.SubsysName)
		}

		m.activeBackgroundWorkers.Wait()

		// Emitted before the net appender closes below so its best-effort flush can
		// deliver this event to the cloud on the way out.
		shutdownDuration := time.Since(shutdownStarted)
		reason, detail := exitReasonAndDetail("unknown")
		m.logger.Activity("shutdown", "complete",
			"pid", os.Getpid(),
			"version", utils.GetVersion(),
			"git_rev", utils.GetRevision(),
			"reason", reason,
			"detail", detail,
			"duration", shutdownDuration.String(),
			"duration_us", shutdownDuration.Microseconds(),
		)

		m.connMu.Lock()
		defer m.connMu.Unlock()

		if m.netAppender != nil {
			m.netAppender.Close()
			m.netAppender = nil
		}

		if m.conn != nil {
			err := m.conn.Close()
			if err != nil {
				m.logger.Warn(err)
			}
		}

		m.conn = nil
	})

	checkDone := func() bool {
		select {
		case <-slowWatcher:
			select {
			// The successful shutdown case has us cancel() the context followed by slowWatcherCancel(),
			// and there's also a chance we shutdown cleanly at the exact same time as the timeout fires,
			// meaning we can select from either channel. If we select from slowWatcher channel, we need
			// to check the context to see if it was cancelled, indicating clean shutdown, or if the
			// stopAllTimeout truly elapsed without shutdown completing.
			case <-ctx.Done():
				// Clean shutdown occurred by timeout
				m.logger.Info("All viam agent subsystems and background workers shut down")
				return true
			default:
				// Timeout truly elapsed without clean shutdown
				m.logger.Fatal("Shutdown timed out, agent exiting now")
				return true
			}
		case <-ctx.Done():
			return true
		default:
			return false
		}
	}

	shutdownComplete := false
	for !shutdownComplete {
		select {
		case <-slowWatcher:
			if checkDone() {
				shutdownComplete = true
			}
		case <-ctx.Done():
			m.logger.Info("All viam agent subsystems and background workers shut down")
			shutdownComplete = true
		case <-slowTicker.C:
			if checkDone() {
				shutdownComplete = true
			}
			m.logger.Warnw("Waiting for clean shutdown",
				"time_elapsed", time.Since(shutdownStarted).String())
		}
	}
}

// StartBackgroundChecks kicks off go routines that loop on a timer to check
// for updates, health checks, and restarts.
func (m *Manager) StartBackgroundChecks(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}

	m.logger.Debug("starting background checks")
	m.activeBackgroundWorkers.Add(1)
	go func() {
		defer utils.Recover(m.logger, func(_ any) {
			// if panic escalates to this height, we should let it crash and get restarted from systemd
			m.logger.Error("serious panic discovered, exiting for clean restart")
			m.globalCancel()
		})
		defer m.activeBackgroundWorkers.Done()

		var deviceAgentConfigCheckInterval time.Duration
		m.cfgMu.RLock()
		wait := m.cfg.AdvancedSettings.WaitForUpdateCheck.Get()
		m.cfgMu.RUnlock()
		if wait {
			deviceAgentConfigCheckInterval = m.CheckUpdates(ctx)
		} else {
			// on initial run without --wait, quickly check for & apply any config update with a short timeout to not delay startup.
			// if it fails, fall back to cached config if available, otherwise default config.
			// note: if running with --enable-*, config retreival fails, and there is no cached config, they will be enabled by default.
			// if you have Disable* in your config, the subsystems will turn off after the next successful GetConfig.
			ctxInit, ctxInitCancel := context.WithTimeout(ctx, 2*time.Second)
			var err error
			deviceAgentConfigCheckInterval, err = m.GetConfig(ctxInit)
			if err != nil {
				m.logger.Infow("initial config retreival failed. will use cached config if available", "err", err)
			}
			ctxInitCancel()
			// premptively start things before we go into the regular update/check/restart
			m.SubsystemHealthChecks(ctx)
		}

		timer := time.NewTimer(deviceAgentConfigCheckInterval)
		defer timer.Stop()
		for {
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				deviceAgentConfigCheckInterval = m.CheckUpdates(ctx)
				m.SubsystemHealthChecks(ctx)
				timer.Reset(deviceAgentConfigCheckInterval)
			}
		}
	}()

	m.activeBackgroundWorkers.Add(1)
	go func() {
		defer m.activeBackgroundWorkers.Done()

		timer := time.NewTimer(minimalNeedsRestartCheckInterval)
		defer timer.Stop()
		for {
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				needsRestartCheckInterval, needsRestart := m.CheckIfNeedsRestart(ctx)
				if needsRestartCheckInterval < minimalNeedsRestartCheckInterval {
					needsRestartCheckInterval = minimalNeedsRestartCheckInterval
				}
				if needsRestart {
					// Do not mark m.agentNeedsRestart and instead Exit immediately; we do not want
					// to wait for viam-server to allow a restart as it may be in a bad state.
					// Prepare viam-server for graceful shutdown with stack traces and module signaling.
					m.viamServer.MarkAppTriggeredRestart()
					m.Exit(fmt.Sprintf("A restart of %s was requested from app", SubsystemName), "app_restart")
				}
				// As with the device agent config check interval, randomly fuzz the interval by
				// +/- 5%.
				timer.Reset(utils.FuzzTime(needsRestartCheckInterval, 0.05))
			}
		}
	}()

	m.activeBackgroundWorkers.Go(func() {
		timer := time.NewTimer(osRebootCheckInterval)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				m.CheckIfOSNeedsReboot(ctx)
				// Some methods of checking for reboots take a long time, so wait for
				// the interval between each invocation rather than using a ticker that
				// continues to run while the check is taking place.
				timer.Reset(osRebootCheckInterval)
			}
		}
	})
}

// dial establishes a connection to the cloud for grpc communication.
// If the dial succeeds, a NetAppender will be attached to m.logger.
func (m *Manager) dial(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if m.cloudConfig == nil {
		return errors.New("cannot dial() until successful config load")
	}
	m.connMu.Lock()
	defer m.connMu.Unlock()
	if m.conn != nil {
		return nil
	}

	u, err := url.Parse(m.cloudConfig.AppAddress)
	if err != nil {
		return err
	}

	dialOpts := make([]rpc.DialOption, 0, 2)

	// Only add credentials when they are set.
	if m.cloudConfig.CloudCred != nil {
		dialOpts = append(dialOpts, m.cloudConfig.CloudCred)
	}

	if u.Scheme == "http" {
		dialOpts = append(dialOpts, rpc.WithInsecure())
	}

	conn, err := rpc.DialDirectGRPC(ctx, u.Host, m.logger.AsZap(), dialOpts...)
	if err != nil {
		return err
	}
	m.conn = conn

	if m.netAppender != nil {
		m.netAppender.SetConn(conn, true)
	} else {
		m.logger.Warn("unintialized NetAppender in dial() -- agent logs won't be uploaded")
	}
	return nil
}

// maybeOffline is used to test whether the provided client connection may be offline or not immediately ready to use.
func maybeOffline(conn grpc.ClientConnInterface) bool {
	if cs, ok := grpchelpers.ConnConnectivityState(conn); ok {
		if cs == connectivity.TransientFailure || cs == connectivity.Connecting {
			return true
		}
	}
	return false
}

// GetConfig retrieves the configuration from the cloud.
func (m *Manager) GetConfig(ctx context.Context) (time.Duration, error) {
	if m.cloudConfig == nil {
		err := errors.New("can't GetConfig until successful config load")
		m.logger.Warn(err)
		return minimalDeviceAgentConfigCheckInterval, err
	}
	timeoutCtx, cancelFunc := context.WithTimeout(ctx, defaultNetworkTimeout)
	defer cancelFunc()

	if err := m.dial(timeoutCtx); err != nil {
		m.logger.Warn(errw.Wrapf(err, "dialing to fetch %s config", SubsystemName))
		return minimalDeviceAgentConfigCheckInterval, err
	}

	agentDeviceServiceClient := pb.NewAgentDeviceServiceClient(m.conn)
	req := &pb.DeviceAgentConfigRequest{
		Id:               m.cloudConfig.ID,
		HostInfo:         m.getHostInfo(),
		VersionInfo:      m.getVersions(),
		AgentUptime:      durationpb.New(time.Since(m.agentStartTime)),
		ViamServerUptime: m.viamServer.Uptime(),
	}

	if maybeOffline(m.conn) {
		return minimalDeviceAgentConfigCheckInterval, errors.New("connection state is TRANSIENT_FAILURE. skipping config fetch")
	}
	resp, err := agentDeviceServiceClient.DeviceAgentConfig(timeoutCtx, req)
	if err != nil {
		m.logger.Warn(errw.Wrapf(err, "fetching %s config", SubsystemName))
		return minimalDeviceAgentConfigCheckInterval, err
	}
	fixWindowsPaths(resp)

	// Store update data in cache, actual binaries are updated later
	err = m.cache.Update(resp.GetAgentUpdateInfo(), SubsystemName)
	if err != nil {
		m.logger.Error(errw.Wrapf(err, "processing update data for %s", SubsystemName))
	}

	err = m.cache.Update(resp.GetViamServerUpdateInfo(), viamserver.SubsysName)
	if err != nil {
		m.logger.Error(errw.Wrapf(err, "processing update data for %s", viamserver.SubsysName))
	}

	cfgFromCloud, err := utils.StackConfigs(resp)
	if err != nil {
		m.logger.Warn(errw.Wrap(err, "processing config"))
	}

	if err := utils.SaveConfigToCache(cfgFromCloud); err != nil {
		m.logger.Warn(err)
	}

	cfg := utils.ApplyCLIArgs(cfgFromCloud)
	m.setDebug(cfg.AdvancedSettings.Debug.Get())
	m.applyLogDeduplication(cfg)

	m.cfgMu.Lock()
	defer m.cfgMu.Unlock()
	m.cfg = cfg
	m.agentConfigRevision = resp.GetRevision()
	m.forcedAgentConfigRevision = resp.GetForcedRevision()

	return resp.GetCheckInterval().AsDuration(), nil
}

// restartAllowed is the maintenance-window gate for every agent-driven restart or OS reboot. It
// bypasses the sensor check when the currently loaded DeviceAgentConfigResponse was force-saved
// (ForcedRevision non-empty and matching Revision); otherwise it defers to the viam-server probe.
// The force-save bypass naturally self-expires: the next non-forced DeviceAgentConfig fetch brings
// a new revision with ForcedRevision cleared, so the probe runs again.
func (m *Manager) restartAllowed(ctx context.Context) bool {
	m.cfgMu.RLock()
	forced := m.forcedAgentConfigRevision != "" && m.forcedAgentConfigRevision == m.agentConfigRevision
	m.cfgMu.RUnlock()
	if forced {
		m.logger.Info("bypassing maintenance window: agent config was force-saved")
		return true
	}
	return m.viamServer.RestartAllowed(ctx)
}

// fixWindowsPaths adds the .exe extension if missing.
func fixWindowsPaths(resp *pb.DeviceAgentConfigResponse) {
	if runtime.GOOS != "windows" {
		return
	}
	if resp.GetAgentUpdateInfo() != nil && !strings.HasSuffix(resp.GetAgentUpdateInfo().GetFilename(), ".exe") {
		resp.AgentUpdateInfo.Filename += ".exe"
	}
	if resp.GetViamServerUpdateInfo() != nil && !strings.HasSuffix(resp.GetViamServerUpdateInfo().GetFilename(), ".exe") {
		resp.ViamServerUpdateInfo.Filename += ".exe"
	}
}

func (m *Manager) getHostInfo() *pb.HostInfo {
	pbInfo := &pb.HostInfo{Platform: runtime.GOOS + "/" + runtime.GOARCH}
	info, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return pbInfo
	}

	distroRegex := regexp.MustCompile(`^ID="?(.+)"?`)
	versionRegex := regexp.MustCompile(`^VERSION_ID="?(.+)"?`)

	matches := distroRegex.FindStringSubmatch(string(info))
	if len(matches) > 1 {
		pbInfo.Distro = matches[1]
	} else {
		return pbInfo
	}

	matches = versionRegex.FindStringSubmatch(string(info))
	if len(matches) > 1 {
		pbInfo.Distro = pbInfo.GetDistro() + ":" + matches[1]
	} else {
		pbInfo.Distro = pbInfo.GetDistro() + ":" + "unknown"
	}
	// Check for specific SBCs
	// Only Raspberry Pi for now
	if pbInfo.GetPlatform() == "linux/arm64" || pbInfo.GetPlatform() == "linux/arm" {
		info, err = os.ReadFile("/sys/firmware/devicetree/base/compatible")
		if err != nil {
			return pbInfo
		}

		if strings.Contains(string(info), "raspberrypi") {
			pbInfo.Tags = append(pbInfo.GetTags(), "rpi")
			if strings.Contains(string(info), "4-model-bbrcm") {
				pbInfo.Tags = append(pbInfo.GetTags(), "rpi4")
			}
		}
	}

	return pbInfo
}

func (m *Manager) getVersions() *pb.VersionInfo {
	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()
	vers := &pb.VersionInfo{
		AgentRunning:        utils.GetVersion(),
		AgentInstalled:      m.cache.AgentVersion(),
		ViamServerRunning:   m.cache.ViamServerRunningVersion(),
		ViamServerInstalled: m.cache.ViamServerVersion(),
	}

	return vers
}

// findPreexistingViamServerProcesses returns any viam-server processes already running when the
// agent starts, along with their module children. Returns nil if none are found.
func (m *Manager) findPreexistingViamServerProcesses(ctx context.Context) []utils.Process {
	pids, err := utils.FindProcessesByName(ctx, viamserver.SubsysName)
	if err != nil {
		m.logger.Warnw("error checking for preexisting viam-server processes", "err", err)
		return nil
	}
	var all []utils.Process
	for _, pid := range pids {
		all = append(all, utils.Process{PID: pid, Name: viamserver.SubsysName})
		children, err := utils.FindChildProcesses(ctx, pid)
		if err != nil {
			m.logger.Warnw("error checking for module processes under preexisting viam-server", "pid", pid, "err", err)
			continue
		}
		all = append(all, children...)
	}
	return all
}

// CheckIfOSNeedsReboot checks whether an OS reboot is pending (due to managed package updates)
// and, if so, whether viam-server's maintenance window is open. When both are true it issues
// a system reboot and exits the agent so systemd can manage the shutdown sequence.
func (m *Manager) CheckIfOSNeedsReboot(ctx context.Context) {
	defer utils.Recover(m.logger, nil)
	if ctx.Err() != nil {
		return
	}

	m.cfgMu.RLock()
	syscfgDisabled := m.cfg.AdvancedSettings.GetDisableSystemConfiguration()
	m.cfgMu.RUnlock()

	if syscfgDisabled || !m.sysConfig.NeedsOSReboot(ctx) {
		return
	}

	if !m.restartAllowed(ctx) {
		m.logger.Info("OS reboot pending, waiting for maintenance window to open")
		return
	}

	m.logger.Info("OS reboot required for package updates; maintenance window is open, initiating reboot")

	var rebootCmd *exec.Cmd
	if runtime.GOOS == "windows" {
		rebootCmd = exec.CommandContext(ctx, "shutdown", "/r", "/t", "0", "/f")
	} else {
		rebootCmd = exec.CommandContext(ctx, "systemctl", "reboot")
	}
	m.logger.Activity("system", "reboot", "reason", "os_update")
	if output, err := rebootCmd.CombinedOutput(); err != nil {
		m.logger.Activity("system", "reboot_abort", "error", err, "output", string(output))
		return
	}

	m.Exit("system reboot initiated for OS package updates", "os_reboot")
}

// Exit cancels the main context so the agent exits to be restarted by the service
// manager. message is the human-readable explanation and reason is the short token
// (e.g. "agent_update", "app_restart"); both are attached to the shutdown activity events.
func (m *Manager) Exit(message, reason string) {
	RecordExitReason(reason, message)
	m.globalCancel()
}
