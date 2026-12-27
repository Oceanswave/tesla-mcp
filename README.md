# tesla-mcp

A private [Model Context Protocol](https://modelcontextprotocol.io) server for one Tesla owner, running on
Cloudflare Workers. It gives an assistant, or any Streamable HTTP MCP client or script, plain tools for the owner's
Tesla vehicles, energy products (Powerwall, solar, Wall Connector), and account: status and data, climate, charging,
closures, media, security settings, navigation, and energy settings. The server has no schedules or routines of its
own: anything recurring, such as a nightly lock, is run by the caller (see
[Locking on a schedule](#locking-on-a-schedule)).

Signed commands use Tesla's Vehicle Command Protocol. Cars that advertise detached AES-GCM support
receive encrypted infotainment commands. The Go conformance suite checks the payloads, handshakes,
signatures and encrypted replies. A few controls only have Fleet REST endpoints. Vehicles that require
signing can refuse those requests. The server never retries a rejected signed command over REST.
[GAP.md](GAP.md) maps the implementation to the published API and the Go library.

One owner connects one Tesla account. `/mcp` accepts the shared `MCP_BEARER_TOKEN` or an OAuth access
token issued after the owner approves a client. See [Connecting MCP clients](#connecting-mcp-clients).

## Tools

The server exposes **108 tools by default**. Enabling `DANGEROUS_COMMANDS_ENABLED` with the string
`"true"` adds **31** for a total of **139**. Every command requires `confirm: true` and supports `dryRun: true`.
Reads take neither flag and never wake the car. Vehicle tools accept a Fleet id or VIN as `vehicle_id`.
The default is `DEFAULT_VIN` or the only vehicle on the account. Energy tools accept `energy_site_id`,
which is optional when the account has one site. See [Scopes](#scopes) for access requirements.

### Core

| Tool                   | Kind    | What it does                                                                                                                                                                                                                                |
| ---------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tesla_vehicles_list`  | read    | List every vehicle by Fleet id, VIN, name and state. locationRestricted marks shares that withhold location.                                                                                                                                |
| `tesla_vehicle_status` | read    | Get the car's current status: online or asleep, and when online whether it is locked, which doors, trunks, or windows are open, battery percent, range, charging state, inside and outside temperature, climate, Sentry Mode, and odometer. |
| `tesla_wake`           | command | Wake the car so it can report status or take commands.                                                                                                                                                                                      |
| `tesla_lock`           | command | Lock with wake and retry. Only confirmed=true means the car reported locked.                                                                                                                                                                |
| `tesla_auth_status`    | read    | Report stored sign-in state and granted scopes without calling Tesla.                                                                                                                                                                       |
| `tesla_audit_recent`   | read    | Show the most recent entries in the audit log of commands, wakes, and sign-in events, newest first.                                                                                                                                         |
| `tesla_vehicle_ping`   | read    | Check that the car is online and accepts this server's signed commands (its virtual key is paired) by sending a signed no-op.                                                                                                               |

### Doors, closures, and alerts

| Tool                  | Kind                   | What it does                                                                    |
| --------------------- | ---------------------- | ------------------------------------------------------------------------------- |
| `tesla_unlock`        | command, **dangerous** | Unlock the car's doors.                                                         |
| `tesla_remote_start`  | command, **dangerous** | Enable keyless driving (remote start) for two minutes.                          |
| `tesla_auto_secure`   | command                | Close the powered doors and lock the car (Model X falcon-wing and front doors). |
| `tesla_trunk_open`    | command, **dangerous** | Open the rear trunk.                                                            |
| `tesla_trunk_close`   | command                | Close a powered rear trunk.                                                     |
| `tesla_frunk_open`    | command, **dangerous** | Open the front trunk (frunk).                                                   |
| `tesla_tonneau_open`  | command, **dangerous** | Open the powered tonneau cover (Cybertruck).                                    |
| `tesla_tonneau_close` | command                | Close the powered tonneau cover (Cybertruck).                                   |
| `tesla_tonneau_stop`  | command                | Stop a moving tonneau cover (Cybertruck).                                       |
| `tesla_windows_vent`  | command, **dangerous** | Vent (slightly open) all windows.                                               |
| `tesla_windows_close` | command                | Close all windows.                                                              |
| `tesla_sunroof_vent`  | command, **dangerous** | Vent the sunroof, on cars with a powered sunroof.                               |
| `tesla_sunroof_close` | command                | Close the sunroof, on cars with a powered sunroof.                              |
| `tesla_sunroof_stop`  | command                | Stop a powered sunroof in its current position. Fleet REST only.                |
| `tesla_honk_horn`     | command                | Honk the horn once.                                                             |
| `tesla_flash_lights`  | command                | Flash the headlights once.                                                      |

### Climate and seats

| Tool                                           | Kind    | What it does                                                                         |
| ---------------------------------------------- | ------- | ------------------------------------------------------------------------------------ |
| `tesla_climate_start`                          | command | Turn on climate control (precondition the cabin) at the current settings.            |
| `tesla_climate_stop`                           | command | Turn off climate control.                                                            |
| `tesla_climate_set_temperatures`               | command | Set the driver and passenger cabin temperatures, in Celsius (15-28).                 |
| `tesla_climate_set_preconditioning_max`        | command | Turn Defrost (maximum preconditioning) on or off.                                    |
| `tesla_climate_set_bioweapon_mode`             | command | Turn Bioweapon Defense Mode on or off, on cars with a HEPA filter.                   |
| `tesla_climate_set_cabin_overheat_protection`  | command | Turn Cabin Overheat Protection on or off, optionally fan only (no A/C).              |
| `tesla_climate_set_cabin_overheat_temperature` | command | Set the temperature at which Cabin Overheat Protection starts: low, medium, or high. |
| `tesla_climate_set_keeper_mode`                | command | Set Climate Keeper: off, on (Keep), dog (Dog Mode), or camp (Camp Mode).             |
| `tesla_seat_heater_set`                        | command | Set seat heater levels for one or more seats.                                        |
| `tesla_seat_cooler_set`                        | command | Set a front seat's ventilation (cooling) level, on cars with ventilated seats.       |
| `tesla_seat_auto_climate_set`                  | command | Turn automatic seat heating and cooling on or off for a front seat.                  |
| `tesla_steering_wheel_heater_set`              | command | Turn the steering wheel heater on or off.                                            |
| `tesla_steering_wheel_auto_heat_set`           | command | Set automatic steering wheel heating. Fleet REST only.                               |
| `tesla_steering_wheel_heater_set_level`        | command | Select off, low or high steering wheel heat. Fleet REST only.                        |

### Charging and schedules

| Tool                                     | Kind                   | What it does                                                                                         |
| ---------------------------------------- | ---------------------- | ---------------------------------------------------------------------------------------------------- |
| `tesla_charge_start`                     | command                | Start charging.                                                                                      |
| `tesla_charge_stop`                      | command                | Stop charging.                                                                                       |
| `tesla_charge_standard`                  | command                | Set the charge limit to the car's standard (daily) level.                                            |
| `tesla_charge_max_range`                 | command                | Set the charge limit to maximum range (100%), for trips.                                             |
| `tesla_charge_set_limit`                 | command                | Set the charge limit, 50 to 100 percent.                                                             |
| `tesla_charge_set_amps`                  | command                | Set the charging current in amps (1-80).                                                             |
| `tesla_charge_port_open`                 | command, **dangerous** | Open the charge port door.                                                                           |
| `tesla_charge_port_close`                | command                | Close the charge port door.                                                                          |
| `tesla_charge_set_scheduled_charging`    | command                | Set or turn off the single scheduled charging start time.                                            |
| `tesla_charge_set_scheduled_departure`   | command                | Set the scheduled departure: the car preconditions and/or charges off-peak to be ready by this time. |
| `tesla_charge_clear_scheduled_departure` | command                | Turn off scheduled departure.                                                                        |
| `tesla_charge_schedule_add`              | command                | Add or replace a charge schedule (firmware 2024.26+).                                                |
| `tesla_charge_schedule_remove`           | command                | Remove one charge schedule by id.                                                                    |
| `tesla_charge_schedules_remove`          | command                | Remove all charge schedules at home, work, and/or other locations.                                   |
| `tesla_precondition_schedule_add`        | command                | Add or replace a cabin preconditioning schedule (firmware 2024.26+), applied at the given location.  |
| `tesla_precondition_schedule_remove`     | command                | Remove one preconditioning schedule by id.                                                           |
| `tesla_precondition_schedules_remove`    | command                | Remove all preconditioning schedules at home, work, and/or other locations.                          |

### Media and power

| Tool                             | Kind    | What it does                                                                      |
| -------------------------------- | ------- | --------------------------------------------------------------------------------- |
| `tesla_low_power_mode_set`       | command | Turn Low Power Mode on or off (Cybertruck).                                       |
| `tesla_keep_accessory_power_set` | command | Turn Keep Accessory Power on or off (keeps 12 V outlets and accessories powered). |
| `tesla_media_set_volume`         | command | Set the media volume, 0 to 10.                                                    |
| `tesla_media_volume_up`          | command | Turn the media volume up one step.                                                |
| `tesla_media_volume_down`        | command | Turn the media volume down one step.                                              |
| `tesla_media_toggle_playback`    | command | Play or pause media.                                                              |
| `tesla_media_next_track`         | command | Skip to the next track.                                                           |
| `tesla_media_previous_track`     | command | Go to the previous track.                                                         |
| `tesla_media_next_favorite`      | command | Go to the next favorite station.                                                  |
| `tesla_media_previous_favorite`  | command | Go to the previous favorite station.                                              |

### Security, access, and settings

| Tool                                      | Kind                   | What it does                                                                                      |
| ----------------------------------------- | ---------------------- | ------------------------------------------------------------------------------------------------- |
| `tesla_sentry_mode_on`                    | command                | Turn Sentry Mode on.                                                                              |
| `tesla_sentry_mode_off`                   | command, **dangerous** | Turn Sentry Mode off.                                                                             |
| `tesla_valet_mode_on`                     | command, **dangerous** | Turn Valet Mode on with a four-digit PIN.                                                         |
| `tesla_valet_mode_off`                    | command, **dangerous** | Turn Valet Mode off.                                                                              |
| `tesla_valet_pin_reset`                   | command, **dangerous** | Clear the Valet Mode PIN.                                                                         |
| `tesla_pin_to_drive_set`                  | command, **dangerous** | Turn PIN to Drive on (with a new four-digit PIN) or off (with the current PIN).                   |
| `tesla_pin_to_drive_reset`                | command, **dangerous** | Reset the PIN to Drive PIN (owner and fleet manager only).                                        |
| `tesla_pin_to_drive_clear_admin`          | command, **dangerous** | Turn off PIN to Drive and clear its PIN without the PIN (owner and fleet manager only).           |
| `tesla_speed_limit_activate`              | command, **dangerous** | Turn Speed Limit Mode on with its four-digit PIN.                                                 |
| `tesla_speed_limit_deactivate`            | command, **dangerous** | Turn Speed Limit Mode off with its four-digit PIN.                                                |
| `tesla_speed_limit_set`                   | command, **dangerous** | Set the Speed Limit Mode maximum speed, 50 to 120 mph.                                            |
| `tesla_speed_limit_clear_pin`             | command, **dangerous** | Clear the Speed Limit Mode PIN (also turns Speed Limit Mode off).                                 |
| `tesla_speed_limit_clear_pin_admin`       | command, **dangerous** | Clear the Speed Limit Mode PIN without the PIN (owner and fleet manager only; firmware 2023.38+). |
| `tesla_parental_controls_activate`        | command, **dangerous** | Activate configured restrictions with a four-digit PIN.                                           |
| `tesla_parental_controls_deactivate`      | command, **dangerous** | Deactivate restrictions using the PIN. The saved PIN remains in place.                            |
| `tesla_parental_controls_clear_pin_admin` | command, **dangerous** | Clear the Parental Controls PIN as the owner or fleet manager.                                    |
| `tesla_parental_controls_enable_setting`  | command, **dangerous** | Change one of seven restrictions while Parental Controls are inactive.                            |
| `tesla_parental_controls_set_speed_limit` | command, **dangerous** | Configure the parental speed cap in mph. Enable the restriction and activate separately.          |
| `tesla_guest_mode_set`                    | command, **dangerous** | Turn Guest Mode on or off.                                                                        |
| `tesla_erase_user_data`                   | command, **dangerous** | Erase user data (profiles, settings, linked accounts) from the car.                               |
| `tesla_homelink_trigger`                  | command, **dangerous** | Trigger HomeLink (garage door or gate).                                                           |
| `tesla_software_update_schedule`          | command, **dangerous** | Schedule installing a downloaded software update after a delay in seconds (0 = now).              |
| `tesla_software_update_cancel`            | command                | Cancel a scheduled software update that has not started installing.                               |
| `tesla_vehicle_set_name`                  | command                | Rename the car.                                                                                   |

### Vehicle data, sharing, and Fleet Telemetry

| Tool                                          | Kind                   | What it does                                                                                                                                                          |
| --------------------------------------------- | ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tesla_vehicle_info`                          | read                   | Read the Fleet record, including connectivity and sharing restrictions, without requesting live status.                                                               |
| `tesla_vehicle_data`                          | read                   | Live vehicle data from the categories you name (vehicle_data).                                                                                                        |
| `tesla_vehicle_data_cached`                   | read                   | The last data the car reported, even while it is asleep or offline (never contacts the car).                                                                          |
| `tesla_vehicle_mobile_enabled`                | read                   | Whether mobile (remote) access is enabled in the car.                                                                                                                 |
| `tesla_vehicle_nearby_charging_sites`         | read                   | Find nearby charging sites. Optionally set count, radius in miles and detail.                                                                                         |
| `tesla_vehicle_recent_alerts`                 | read                   | Recent alerts the car has raised.                                                                                                                                     |
| `tesla_vehicle_release_notes`                 | read                   | Read installed or staged release notes, optionally by numeric language code.                                                                                          |
| `tesla_vehicle_service_data`                  | read                   | The car's service status (for example an open service visit).                                                                                                         |
| `tesla_vehicle_service_history`               | read                   | Page through completed visits during current ownership, newest first.                                                                                                 |
| `tesla_vehicle_service_history_visit`         | read                   | Read work items and invoice totals for a service_visit_id. Cost may be null.                                                                                          |
| `tesla_vehicle_fleet_status`                  | read                   | Firmware version, whether signed commands are required, Fleet Telemetry version, and the number of keys.                                                              |
| `tesla_vehicle_options`                       | read                   | The car's option and configuration details.                                                                                                                           |
| `tesla_vehicle_warranty`                      | read                   | Warranty information for the car.                                                                                                                                     |
| `tesla_vehicle_eligible_subscriptions`        | read                   | Subscriptions the car is eligible for (for example Premium Connectivity).                                                                                             |
| `tesla_vehicle_eligible_upgrades`             | read                   | Software upgrades the car is eligible for.                                                                                                                            |
| `tesla_vehicle_charging_history`              | read                   | Paid charging history (Supercharger sessions, fees) for the car.                                                                                                      |
| `tesla_vehicle_fleet_telemetry_config`        | read                   | The car's Fleet Telemetry streaming configuration for this app: whether it is synced and whether the config limit is reached.                                         |
| `tesla_vehicle_fleet_telemetry_errors`        | read                   | Recent Fleet Telemetry errors the car reported for this app's configuration.                                                                                          |
| `tesla_vehicle_fleet_telemetry_config_delete` | command                | Remove this app's Fleet Telemetry streaming configuration from the car.                                                                                               |
| `tesla_vehicle_drivers_list`                  | read                   | Drivers who have access to the car through sharing (owner only).                                                                                                      |
| `tesla_vehicle_driver_remove`                 | command                | Remove a shared driver's access to the car.                                                                                                                           |
| `tesla_vehicle_share_invites_list`            | read                   | Page through active share invitations for the car (up to 25 per page).                                                                                                |
| `tesla_vehicle_share_invite_create`           | command, **dangerous** | Create a single-use invitation link (valid 24 hours) that gives whoever redeems it driver access to the car in the Tesla app, including location and remote commands. |
| `tesla_vehicle_share_invite_revoke`           | command                | Revoke a share invitation so its link no longer works.                                                                                                                |

### Navigation and sound

| Tool                                 | Kind    | What it does                                                                                     |
| ------------------------------------ | ------- | ------------------------------------------------------------------------------------------------ |
| `tesla_navigation_send_destination`  | command | Send an address or place name to the car's navigation, as sharing it from the Tesla app does.    |
| `tesla_navigation_send_coordinates`  | command | Start navigation to coordinates.                                                                 |
| `tesla_navigation_send_supercharger` | command | Start navigation to a Supercharger by id (for example from tesla_vehicle_nearby_charging_sites). |
| `tesla_navigation_send_waypoints`    | command | Send a multi-stop route to the car's navigation as Google Maps place ids, in order.              |
| `tesla_play_sound`                   | command | Play a sound on the external speaker (Boombox): locate_ping or fart.                             |

### Energy (Powerwall, solar, Wall Connector)

| Tool                                                 | Kind    | What it does                                                                                                                             |
| ---------------------------------------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `tesla_energy_live_status`                           | read    | Live power flows (solar, battery, grid, home), battery percent, grid status, and Storm Watch state.                                      |
| `tesla_energy_site_info`                             | read    | Site configuration: installed assets, backup reserve, operation mode, tariff, and supported features.                                    |
| `tesla_energy_site_status`                           | read    | Battery percent and power, site name, and Storm Watch state.                                                                             |
| `tesla_energy_backup_time_remaining`                 | read    | Estimated hours the battery can power the home in an outage at the current load.                                                         |
| `tesla_energy_history`                               | read    | Energy produced, consumed, imported, and exported, aggregated by period (Wh).                                                            |
| `tesla_energy_backup_history`                        | read    | Past grid outages (backup events) and their duration.                                                                                    |
| `tesla_energy_charge_history`                        | read    | Wall Connector charging sessions and energy (Wh).                                                                                        |
| `tesla_energy_charger_live_status`                   | read    | Live state and power of the site's Wall Connectors.                                                                                      |
| `tesla_energy_tariff_rate`                           | read    | The site's utility rate plan: time-of-use periods and buy and sell prices.                                                               |
| `tesla_energy_set_backup_reserve`                    | command | Set the battery's backup reserve: the percent kept for outages.                                                                          |
| `tesla_energy_set_operation_mode`                    | command | Set the operation mode: self_consumption (self-powered) or autonomous (time-based control).                                              |
| `tesla_energy_set_storm_watch`                       | command | Turn Storm Watch on or off (charge fully ahead of severe weather).                                                                       |
| `tesla_energy_set_grid_import_export`                | command | Allow or disallow charging the battery from the grid, and set what may be exported to the grid: pv_only, battery_ok, or never.           |
| `tesla_energy_set_off_grid_vehicle_charging_reserve` | command | During an outage, stop charging vehicles from the battery below this percent.                                                            |
| `tesla_energy_set_time_of_use`                       | command | Replace the site's time-of-use tariff with tariff_content_v2 (Tesla's tariff structure: seasons, energy_charges, sell_tariff, currency). |

### Account

| Tool                                | Kind                   | What it does                                                                                      |
| ----------------------------------- | ---------------------- | ------------------------------------------------------------------------------------------------- |
| `tesla_account_products`            | read                   | Every vehicle and energy product on the account, with energy_site_id values for the energy tools. |
| `tesla_account_charging_invoice`    | read                   | Fetch a charging invoice PDF by content_id as an embedded resource (up to 2 MiB).                 |
| `tesla_account_share_invite_redeem` | command, **dangerous** | Accept a single-use invitation to join another vehicle as a driver.                               |
| `tesla_account_me`                  | read                   | The signed-in account's profile summary.                                                          |
| `tesla_account_region`              | read                   | The account's region and its Fleet API base URL.                                                  |
| `tesla_account_orders`              | read                   | The account's active vehicle orders.                                                              |
| `tesla_account_feature_config`      | read                   | Feature flags Tesla sets for the account.                                                         |

### History, invoices and access

- Use `page` and `per_page` with `tesla_vehicle_service_history`. Keep following `pagination.next` until
  it is null, even on empty pages. Deduplicate by `service_visit_id` and pass that id unchanged to
  `tesla_vehicle_service_history_visit`. Large ids arrive as strings. Tesla can withhold costs and work items.
- Charging history returns the requested page under `data.data`. Follow `pagination.next` for more.
  The optional sort applies to the current page. Pass both time bounds for a repeatable search.
  A missing start defaults to the Unix epoch and a missing end defaults to the current time.
- Pass an invoice's `invoices[].contentId` as `content_id` to `tesla_account_charging_invoice`.
  The MCP response includes a PDF resource in `content`. The structured result gives its type and size.
  Invoices, service records, invitation links and codes can contain private information.
- Energy, backup and charge history require `start_date` and `end_date` with RFC 3339 offsets and an
  IANA `time_zone`. Energy and backup history also require `period`.
- A driver with `locationRestricted: true` cannot request `location_data` even with a location grant.
  The owner must change sharing permissions. Reauthorizing the same client cannot lift this restriction.

## Safety model

- **Confirmation required.** Every state-changing tool refuses to act unless called with `confirm: true`, and
  accepts `dryRun: true` to validate inputs locally, including cross-field rules. A dry run does not check
  vehicle membership, live state or firmware support. Refusals are audited.
- **Dangerous commands are off by default.** Unlock, remote start, opening the trunk, frunk, tonneau, windows,
  sunroof, or charge port, turning Sentry Mode off, Valet Mode, PIN to Drive, Speed Limit Mode, Parental Controls, Guest Mode, data
  erase, HomeLink, scheduling a software update, and creating or accepting a share invite are only registered when
  `DANGEROUS_COMMANDS_ENABLED` is exactly `"true"` (default `"false"`). The server checks the same flag again before
  sending any of them.
- **Never wakes implicitly.** Reads report "asleep" instead of waking the car, and commands to an asleep car fail
  with `vehicle_asleep`. Only `tesla_wake` and `tesla_lock` wake it.
- **Explicit allowlists.** The signer only builds the commands in `SIGNED_COMMANDS`, and REST calls only go to the
  endpoints in `src/tesla/endpoints.ts`, from fixed path templates. It is not a generic proxy.
- **Secrets stay secret.** Tesla tokens are stored AES-256-GCM encrypted in a Durable Object. Tokens, keys, and
  raw Tesla responses are never logged or written to the audit log.
- **Fail closed.** `/mcp` refuses every request without a valid `MCP_BEARER_TOKEN` or OAuth access token, and
  `/authorize` approves nothing while `OAUTH_ADMIN_PASSPHRASE` is unset. A command key that does not match the
  published public key refuses to sign.

## Locking

`tesla_lock` wakes an offline car when necessary and polls for up to 90 seconds per wake. It starts
at most four lock attempts within seven minutes. A call already in progress can finish later.
After a lost response it only retries if the car reports unlocked. A later failed read never erases
a definite unlocked result.

A verified lock returns `locked: true` and `confirmed: true`. If Tesla accepted a command but the state is
unavailable, the tool returns `locked: null`, `confirmed: false` and `detail: "accepted_unconfirmed"`.
Check the car before relying on it. Failures include an `error` and, for command failures, a `reason`.

## Locking on a schedule

The server runs nothing on its own. To lock the car every night (or on any other schedule), let your own scheduler
(cron, a systemd timer, an assistant's routine, a CI job) call the MCP tools at `https://<your-domain>/mcp` with
`Authorization: Bearer <MCP_BEARER_TOKEN>` (or an access token for a [static client](#static-clients-one-per-agent)
created for the job):

1. Optionally call `tesla_auth_status`. If `authState` is `reauth_required`, alert the owner to sign in again
   (below) instead of trying to lock.
2. Call `tesla_lock` with `{"confirm": true}` (and `vehicle_id` if the account has more than one car and
   `DEFAULT_VIN` is not set). Allow for the seven-minute budget and an in-flight request.
3. Require `confirmed: true` for success. Alert the owner on an unconfirmed lock or an error.
   Report `error` and `reason` when available. Avoid immediate retries after an uncertain outcome.

## Command notifications (webhook)

Notifications are off by default. When enabled, the server sends a JSON POST for each selected audit row in the
background. Slow or failed delivery leaves the command result unchanged. A read generates no command event, though
a sign-in or refresh failure during a read can produce a system event.

### Test without waking a vehicle

1. Set `NOTIFY_DRY_RUN` to `"true"` in `vars` in the ignored `wrangler.owner.jsonc` and deploy with
   `npx wrangler deploy --config wrangler.owner.jsonc --keep-vars`. No webhook secrets are needed for this step.
2. Run `npx wrangler tail --config wrangler.owner.jsonc` and call `tesla_wake` with
   `{"confirm": true, "dryRun": true}`. Check for a masked `dry_run` event. The tool skips Tesla and the
   Worker logs the payload without contacting the webhook. Treat these logs as private.
3. To enable delivery, choose a trusted HTTPS receiver. Its URL must have no embedded credentials or fragment.
   Store the URL and the receiver's full `Authorization` header value, including the scheme, as separate secrets.
   Use a dedicated credential for this receiver. Keep Tesla and MCP credentials separate.

   ```sh
   npx wrangler secret put NOTIFY_URL --config wrangler.owner.jsonc
   npx wrangler secret put NOTIFY_AUTH --config wrangler.owner.jsonc
   ```

4. Set `NOTIFY_DRY_RUN` back to `"false"` and deploy again. Repeat the **tool** dry run to test live delivery
   without waking the vehicle. Verify the event at the receiver. A missing or invalid secret prevents delivery.
   To disable delivery, remove `NOTIFY_URL` with `npx wrangler secret delete NOTIFY_URL --config wrangler.owner.jsonc`.

### Payload

```json
{
  "source": "tesla-mcp",
  "event": "command",
  "id": "1042",
  "ts": "2026-10-31T12:00:00.000Z",
  "action": "door_unlock",
  "caller": "tool",
  "outcome": "denied",
  "detail": "dangerous_disabled",
  "vehicle": "…0123",
  "dangerous": true
}
```

- `id` identifies the audit row. `action`, `outcome` and `detail` correspond to `tesla_audit_recent`.
- `caller` is `tool` for a command or `system` for events such as `tokens_seeded`, `token_refresh` and `browser_sign_in`.
- `vehicle` is `null` when no Fleet vehicle id is available. Vehicle and energy site ids show only their last
  four characters. Short ids are hidden entirely. The payload omits tokens, full VINs, locations and command inputs.
- `dangerous` indicates that the [safety model](#safety-model) gates the command, even if the server refused it.

The receiver should check the `Authorization` header and deduplicate by `Idempotency-Key` (`tesla-<id>`).
Delivery is best effort. Each attempt has a five-second timeout. Network errors, timeouts and 5xx responses
except 504 get one retry with the same key. The server never follows redirects or retries a 4xx or 504.

### Filters

Optional comma-separated lists in `vars` in `wrangler.owner.jsonc` control routine delivery. Empty lists
match all events. When both lists are set, both must match.

- `NOTIFY_ACTIONS` takes audit action names from `tesla_audit_recent`, for example `lock,wake,door_unlock`.
- `NOTIFY_OUTCOMES` accepts `ok`, `error` and `denied`.

An audited `denied` event always bypasses the filters. Examples include a missing confirmation, an invalid
combination of command parameters and a refusal at the dangerous-command gate. A tool dry run produces an
`ok` event with `detail` set to `dry_run`. Only the Worker setting `NOTIFY_DRY_RUN` suppresses delivery
of every selected event while previewing the payloads in logs.

## Scopes

Browser sign-in (`/login`) asks Tesla for all nine scopes the tools use, with `prompt_missing_scopes=true` so an
earlier, narrower grant is widened:
`openid offline_access vehicle_device_data vehicle_cmds vehicle_location vehicle_charging_cmds user_data energy_device_data energy_cmds`.
Your developer app must allow each of them (tick them in the developer portal), or Tesla grants fewer. Tesla may
also let the owner untick some on its consent page. `tesla_auth_status` lists the scopes the stored sign-in
actually has. Vehicle discovery, status, wake and orders use `vehicle_device_data`. Lock needs this
scope as well as `vehicle_cmds`. The latter covers mobile access status, driver sharing and vehicle commands.
Tesla accepts either command scope for charging and preconditioning schedules.

| Scope                   | Tools                                                                 |
| ----------------------- | --------------------------------------------------------------------- |
| `vehicle_location`      | `tesla_vehicle_data` when requesting `location_data`                  |
| `vehicle_charging_cmds` | `tesla_vehicle_charging_history` and `tesla_account_charging_invoice` |
| `user_data`             | `tesla_account_me` and `tesla_account_feature_config`                 |
| `energy_device_data`    | Energy reads                                                          |
| `energy_cmds`           | Energy settings                                                       |

`tesla_account_products` accepts vehicle or energy data access. `tesla_account_region` accepts any of
the seven product or user scopes.

A `forbidden` response can indicate missing scopes or insufficient product access. A refresh token from elsewhere
(`TESLA_BOOTSTRAP_REFRESH_TOKEN`) keeps whatever scopes it was issued with. [GAP.md](GAP.md) has the full mapping.

## Self-hosting

You need a Tesla developer account, a Cloudflare account, and a domain you control (Tesla fetches your public key
from it). Use a Node release supported by `package.json` and run `npm ci`.

**Keep deployment settings local.** For a new installation, copy the template once.

```sh
cp -n wrangler.jsonc wrangler.owner.jsonc
```

Edit the ignored `wrangler.owner.jsonc`. The tracked template has empty owner fields, a placeholder KV id
and dangerous commands disabled. On upgrades, keep the existing KV namespace, Durable Object bindings,
public key, redirect settings, default vehicle and feature flags. Never put secrets in either file.
Use the same local config for all Wrangler operations on this Worker.

1. **Create a Tesla developer application** at [developer.tesla.com](https://developer.tesla.com). Set the allowed
   origin to `https://<your-domain>` and the redirect URI to `https://<your-domain>/callback`, the same value
   `OAUTH_REDIRECT_BASE` will produce (step 3). Tesla's portal rejects domains that contain "tesla". Tick the scopes listed under [Scopes](#scopes): vehicle information,
   vehicle location, vehicle commands, vehicle charging management, profile information, energy product
   information, and energy product commands.

2. **Generate a P-256 command key** somewhere outside this repository (`*.pem` and `keys/` are gitignored, but keep
   the private key off disk where you can):

   ```sh
   openssl ecparam -name prime256v1 -genkey -noout -out private-key.pem
   openssl ec -in private-key.pem -pubout -out public-key.pem
   ```

3. **Publish the public key.** Put the contents of `public-key.pem` in `TESLA_PUBLIC_KEY_PEM` in `wrangler.owner.jsonc`
   (newlines as `\n`). After deploying, it is served at
   `https://<your-domain>/.well-known/appspecific/com.tesla.3p.public-key.pem`. If your account is outside North
   America, change `TESLA_FLEET_BASE_URL` to your region's Fleet API host. Set `OAUTH_REDIRECT_BASE` to
   `https://<your-domain>`: browser sign-in sends Tesla `${OAUTH_REDIRECT_BASE}/callback`. If the account has more
   than one car, set `DEFAULT_VIN` to the VIN (or Fleet vehicle id) tools should use when called without
   `vehicle_id`; it must be a car on the account. Left empty, the account's only car is used, and an account with
   several cars needs `vehicle_id` on every call (the error lists each car's name, id, and VIN).

4. **Set secrets** (see `.dev.vars.example` for what each one is):

   ```sh
   npx wrangler secret put MCP_BEARER_TOKEN --config wrangler.owner.jsonc
   npx wrangler secret put TESLA_CLIENT_ID --config wrangler.owner.jsonc
   npx wrangler secret put TESLA_CLIENT_SECRET --config wrangler.owner.jsonc
   openssl pkcs8 -topk8 -nocrypt -in private-key.pem -outform DER | base64 | tr -d '\n' \
     | npx wrangler secret put TESLA_COMMAND_PRIVATE_KEY_PKCS8_B64 --config wrangler.owner.jsonc
   openssl rand -base64 32 | npx wrangler secret put TOKEN_ENCRYPTION_KEY --config wrangler.owner.jsonc
   npx wrangler secret put TESLA_BOOTSTRAP_REFRESH_TOKEN --config wrangler.owner.jsonc   # optional, see step 7
   npx wrangler secret put OAUTH_ADMIN_PASSPHRASE --config wrangler.owner.jsonc          # approves OAuth clients at /authorize
   ```

   Choose a long passphrase for `OAUTH_ADMIN_PASSPHRASE` (for example `openssl rand -base64 24`) and keep it in a
   password manager: anyone who knows it can connect an MCP client. Without it, `/authorize` refuses every request.

   **Create the OAuth KV namespace** and put the id it prints into `kv_namespaces` in `wrangler.owner.jsonc` (replacing
   `REPLACE_WITH_OAUTH_KV_ID`):

   ```sh
   npx wrangler kv namespace create OAUTH_KV --config wrangler.owner.jsonc
   ```

5. **Deploy** with `npx wrangler deploy --config wrangler.owner.jsonc --keep-vars`, then attach your domain to the Worker (Workers & Pages → your
   Worker → Domains & Routes → Custom domain). You can smoke-test `/healthz` on your workers.dev URL first, but
   Tesla registration needs your own domain.

6. **Register as a Tesla partner** for your domain (once per region), using a partner token:

   ```sh
   PARTNER_TOKEN=$(curl -s -X POST https://fleet-auth.prd.vn.cloud.tesla.com/oauth2/v3/token \
     -d grant_type=client_credentials -d client_id="$TESLA_CLIENT_ID" -d client_secret="$TESLA_CLIENT_SECRET" \
     -d scope="openid vehicle_device_data vehicle_cmds" \
     -d audience=https://fleet-api.prd.na.vn.cloud.tesla.com | jq -r .access_token)
   curl -s -X POST https://fleet-api.prd.na.vn.cloud.tesla.com/api/1/partner_accounts \
     -H "Authorization: Bearer $PARTNER_TOKEN" -H 'Content-Type: application/json' \
     -d '{"domain":"<your-domain>"}'
   ```

7. **Sign in with Tesla.** Open `https://<your-domain>/login` in a browser, sign in to Tesla, and approve the
   scopes. Tesla sends you back to `/callback`, which exchanges the code, stores the tokens encrypted (replacing
   any stored ones), and shows `Tesla sign-in updated, scopes: ...` with the scopes Tesla granted. The link from
   `/login` works once, for ten minutes. The redirect URI sent to Tesla is `${OAUTH_REDIRECT_BASE}/callback`, from the
   non-secret `OAUTH_REDIRECT_BASE` var in `wrangler.owner.jsonc` (an https URL; a trailing slash is dropped). It is
   never taken from the request host, and it must match a redirect URI in the developer app exactly. Tesla
   rotates refresh tokens and the Worker keeps the newest, so do not share this sign-in with another Tesla tool:
   whichever one refreshes second is locked out.

   `/login` is public. The server remembers which Tesla account its tokens belong to (the access token's
   `sub`), and `/callback` refuses any other account and changes nothing. A `TESLA_BOOTSTRAP_REFRESH_TOKEN` not
   used yet is tried before the code, so it names the account first. On a server that has never held a token,
   the first successful sign-in claims the account. Seed it before granting public access or restrict access
   until you complete the first sign-in. Browser grants need a usable account subject. To move
   the server to another account, set a refresh token for it with `TESLA_BOOTSTRAP_REFRESH_TOKEN` (below).

   Instead of the browser, you can complete Tesla's authorization-code flow elsewhere and store the refresh token
   with `npx wrangler secret put TESLA_BOOTSTRAP_REFRESH_TOKEN --config wrangler.owner.jsonc`. It seeds the encrypted token store once per
   distinct value; a browser sign-in supersedes the value set at the time.

   **Moving sign-in to another domain.** Set `OAUTH_REDIRECT_BASE` in `wrangler.owner.jsonc` to the new
   `https://<base>` and deploy, register `https://<base>/callback` as a redirect URI (and the origin as an allowed
   origin) in the developer app at developer.tesla.com, and route the domain to the Worker (Domains & Routes →
   Custom domain). A `/login` link opened before the change no longer completes; start again at `/login`. If the
   var is missing or not an https URL, `/login` and `/callback` show a configuration error and change nothing.

   **Signing in again (`reauth_required`).** If Tesla rejects the stored sign-in (a revoked or expired refresh
   token), every tool fails with `reauth_required`, a code-only error is logged, and no further refreshes are tried.
   Open `https://<your-domain>/login` again. Alternatively, run `npx wrangler secret put TESLA_BOOTSTRAP_REFRESH_TOKEN --config wrangler.owner.jsonc` with a new refresh token: any value that has not been seeded before replaces the
   stored tokens on the next request; setting the same value again does nothing.

8. **Pair the virtual key with the car.** On the phone with the Tesla app, open `https://tesla.com/_ak/<your-domain>`
   and approve the key. Signed commands fail with "pairing required" until this is done.

9. **Connect your MCP client** to `https://<your-domain>/mcp`: see [Connecting MCP clients](#connecting-mcp-clients).

## Connecting MCP clients

`/mcp` accepts either credential in `Authorization: Bearer ...`:

- the static `MCP_BEARER_TOKEN`, exactly as before (compared in constant time), for scripts and clients that take a
  fixed header; or
- an access token from the server's OAuth 2.1 front door, for clients such as Claude's custom connectors that sign
  in with OAuth.

A request without a valid one gets `401` with
`WWW-Authenticate: Bearer realm="tesla-mcp", resource_metadata="https://<host>/.well-known/oauth-protected-resource/mcp", ...`,
where MCP clients start OAuth discovery. The host is the one the request was sent to.

### OAuth endpoints

| Endpoint                                                                                 | What it is                                                                                                                                                                                                  |
| ---------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /.well-known/oauth-protected-resource`, `/.well-known/oauth-protected-resource/mcp` | Protected resource metadata (RFC 9728): `resource` is `https://<host>/mcp`, `authorization_servers` is `https://<host>`.                                                                                    |
| `GET /.well-known/oauth-authorization-server`                                            | Authorization server metadata (RFC 8414): `/authorize`, `/token`, `/register`, PKCE `S256` only, `authorization_code` and `refresh_token`, client auth `none`, `client_secret_post`, `client_secret_basic`. |
| `POST /register`                                                                         | Dynamic client registration (RFC 7591). Redirect URIs must be on the [allowlist](#redirect-uri-allowlist).                                                                                                  |
| `GET /authorize`                                                                         | The approval page: shows the client's name and redirect URI and asks for `OAUTH_ADMIN_PASSPHRASE`. PKCE with `S256` is required for every client.                                                           |
| `POST /token`                                                                            | Exchanges the code (with the PKCE verifier) and refreshes tokens. Refresh tokens rotate: once the new one is used, the old one is dead. Also handles revocation (RFC 7009).                                 |
| `GET, POST /admin/clients`, `DELETE /admin/clients/<id>`                                 | Static clients (below). Needs `MCP_BEARER_TOKEN`.                                                                                                                                                           |

### OAuth session lifetime

By default, an owner approval expires **30 days after sign-in**, even for a client that refreshes every hour.
To allow approved clients to keep refreshing until you revoke access, set `OAUTH_SESSION_EXPIRY_ENABLED` to
the string `"false"` in `vars` in the ignored `wrangler.owner.jsonc` and deploy. The approval page shows
the lifetime before you approve. Missing or unrecognized values keep the 30-day limit.

- This setting applies to **new approvals**. Reconnect an existing client once to pick up a changed lifetime.
  Re-enabling expiry does not shorten previously issued approvals. Revoke a client to end its access.
- A persistent approval keeps its client registration. Public registrations without approval still have the
  provider's 90-day cleanup timer. Protect the client's refresh token and revoke lost or unused clients
  through [client management](#static-clients-one-per-agent).
- Access tokens still last one hour. The client must refresh and save each rotated token. Provider downtime,
  revocation or a lost credential can still require reconnection. The static `MCP_BEARER_TOKEN` has no
  scheduled expiry. Tesla account sign-in and vehicle sessions are separate.

Tokens, codes and client secrets are stored only as hashes in `OAUTH_KV` by
[Cloudflare's OAuth provider](https://github.com/cloudflare/workers-oauth-provider/blob/main/docs/advanced-configuration.md#token-and-client-lifetimes).
`/mcp`, `/token`, `/register`, and `/.well-known/*` answer CORS preflights before any authentication, allow the
`Authorization`, `Content-Type`, `Mcp-Session-Id`, and `Mcp-Protocol-Version` headers, and expose `WWW-Authenticate`.

**The approval page** is gated by the `OAUTH_ADMIN_PASSPHRASE` secret. Each page carries a one-time approval token
bound to that exact request and lifetime (10 minutes, single use), so a form cannot be replayed or posted from elsewhere. After 5
wrong passphrases from one IP, that IP is refused for 15 minutes. Only approve a connection you just started.

### Claude (custom connector)

In Claude, use `https://<your-domain>/mcp` for the custom connector.

- For dynamic registration leave the OAuth client ID and secret empty. Claude registers at `/register`.
  Enter `OAUTH_ADMIN_PASSPHRASE` at `/authorize` to approve.
- For a static client, create one with the default redirect URIs. Paste the client id and secret into the
  connector's advanced settings. Approve it once at `/authorize`.

### Static clients (one per agent)

Give each agent or script its own client, so it can be revoked on its own. Create one (the secret is shown once,
and stored only as a hash):

```sh
curl -s -X POST https://<your-domain>/admin/clients \
  -H "Authorization: Bearer $MCP_BEARER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "nightly-lock agent", "redirect_uris": ["http://localhost:8976/callback"]}'
# {"client_id":"...","client_secret":"...","redirect_uris":[...],...}
```

`redirect_uris` is optional and defaults to Claude's two callbacks. The client authenticates at `/token` with
`client_secret_basic` or `client_secret_post`, and still uses PKCE. List clients (ids, names, redirect URIs; never
secrets), including dynamically registered ones:

```sh
curl -s https://<your-domain>/admin/clients -H "Authorization: Bearer $MCP_BEARER_TOKEN"
```

Revoke a client: it can no longer sign in or refresh, and every access and refresh token it holds is rejected at once.

```sh
curl -s -X DELETE https://<your-domain>/admin/clients/<client_id> -H "Authorization: Bearer $MCP_BEARER_TOKEN"
```

### Redirect URI allowlist

Registration (`/register` and `/admin/clients`) and every `/authorize` request accept only:

- `https://claude.ai/api/mcp/auth_callback` and `https://claude.com/api/mcp/auth_callback`;
- `http://localhost:<any port>/<any path>` and `http://127.0.0.1:<any port>/<any path>`, for local MCP clients;
- any URI listed, comma separated and matched exactly, in the `OAUTH_EXTRA_REDIRECT_URIS` var in `wrangler.owner.jsonc`.

Removing a URI from `OAUTH_EXTRA_REDIRECT_URIS` stops `/authorize` from using it for clients registered earlier too.

## Development

```sh
npm ci
npm run check       # typecheck, Biome lint, tests
npm run deploy:dry  # bundle without deploying
```

Tests run in the Workers runtime against a simulated Tesla (Fleet API, OAuth, energy sites, and a vehicle that runs
real VCSEC and infotainment sessions: ECDH handshakes, signature checks, and encrypted replies). All test credentials
are generated at runtime. The Python cross-check of the VCSEC lock in `test/vcp-vectors.test.ts` comes from
`scripts/vcsec_vectors.py`.

`bash conformance/run.sh` (needs Go and git) checks the shared vectors against Tesla's official Go implementation at
a pinned commit of `teslamotors/vehicle-command`:

- `test/vectors/vcsec-lock.json` and `test/vectors/infotainment-honk.json`: key derivation, the handshake, signing,
  the response request hash, and AES-GCM reply decryption, in both domains, through Tesla's Signer and Verifier.
- `test/vectors/vcp-commands.json`: the payload of every signed command, byte for byte, as Tesla's own
  `pkg/vehicle` methods build it.

The infotainment fixtures exercise both the conventional HMAC request and negotiated detached AES-GCM.
`/healthz` and MCP initialization report the release version from `package.json`.

CI runs it as the `go-conformance` job. Without a local Go, `docker run --rm -v "$PWD":/repo:ro -w /repo
golang:1.27.3 bash conformance/run.sh` works too.

## License

MIT. See [LICENSE](LICENSE).
