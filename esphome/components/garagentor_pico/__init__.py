"""ESPHome side of the Garagentor bus MCU (Raspberry Pi Pico).

Reads the door status frames of the Pico and passes challenge requests and
signed commands of the phones through to it. This component cannot move the
door by itself: the Pico only acts on a command that carries a valid signature
of an authorised phone, and it checks that signature itself.
"""
import esphome.codegen as cg
from esphome.components import uart
import esphome.config_validation as cv
from esphome.const import CONF_ID

DEPENDENCIES = ["uart"]

CONF_GARAGENTOR_PICO_ID = "garagentor_pico_id"
CONF_LINK_TIMEOUT = "link_timeout"

garagentor_pico_ns = cg.esphome_ns.namespace("garagentor_pico")
GaragentorPico = garagentor_pico_ns.class_("GaragentorPico", cg.Component, uart.UARTDevice)

CONFIG_SCHEMA = (
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(GaragentorPico),
            # The Pico sends a status frame every second while the drive talks to it.
            cv.Optional(CONF_LINK_TIMEOUT, default="10s"): cv.positive_time_period_milliseconds,
        }
    )
    .extend(cv.COMPONENT_SCHEMA)
    .extend(uart.UART_DEVICE_SCHEMA)
)

FINAL_VALIDATE_SCHEMA = uart.final_validate_device_schema(
    "garagentor_pico", require_tx=True, require_rx=True, baud_rate=19200
)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    await uart.register_uart_device(var, config)
    cg.add(var.set_link_timeout(config[CONF_LINK_TIMEOUT]))
