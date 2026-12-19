import esphome.codegen as cg
from esphome.components import binary_sensor
import esphome.config_validation as cv
from esphome.const import (
    DEVICE_CLASS_CONNECTIVITY,
    DEVICE_CLASS_PROBLEM,
    DEVICE_CLASS_SAFETY,
    ENTITY_CATEGORY_DIAGNOSTIC,
)

from . import CONF_GARAGENTOR_PICO_ID, GaragentorPico

DEPENDENCIES = ["garagentor_pico"]

CONF_LINK = "link"
CONF_RELAY = "relay"
CONF_ERROR = "error"
CONF_PREWARN = "prewarn"

CONFIG_SCHEMA = cv.Schema(
    {
        cv.GenerateID(CONF_GARAGENTOR_PICO_ID): cv.use_id(GaragentorPico),
        # On while status frames arrive from the Pico (= the drive talks to the Pico).
        cv.Optional(CONF_LINK): binary_sensor.binary_sensor_schema(
            device_class=DEVICE_CLASS_CONNECTIVITY,
            entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
        ),
        cv.Optional(CONF_RELAY): binary_sensor.binary_sensor_schema(),
        cv.Optional(CONF_ERROR): binary_sensor.binary_sensor_schema(device_class=DEVICE_CLASS_PROBLEM),
        cv.Optional(CONF_PREWARN): binary_sensor.binary_sensor_schema(device_class=DEVICE_CLASS_SAFETY),
    }
)


async def to_code(config):
    hub = await cg.get_variable(config[CONF_GARAGENTOR_PICO_ID])
    for key, setter in (
        (CONF_LINK, hub.set_link_binary_sensor),
        (CONF_RELAY, hub.set_relay_binary_sensor),
        (CONF_ERROR, hub.set_error_binary_sensor),
        (CONF_PREWARN, hub.set_prewarn_binary_sensor),
    ):
        if conf := config.get(key):
            cg.add(setter(await binary_sensor.new_binary_sensor(conf)))
