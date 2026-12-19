import esphome.codegen as cg
from esphome.components import text_sensor
import esphome.config_validation as cv
from esphome.const import ENTITY_CATEGORY_DIAGNOSTIC

from . import CONF_GARAGENTOR_PICO_ID, GaragentorPico

DEPENDENCIES = ["garagentor_pico"]

CONF_STATUS = "status"
CONF_LAST_COMMAND = "last_command"

CONFIG_SCHEMA = cv.Schema(
    {
        cv.GenerateID(CONF_GARAGENTOR_PICO_ID): cv.use_id(GaragentorPico),
        # Open, Closed, Opening, Closing, Stopped, Venting, Error
        cv.Optional(CONF_STATUS): text_sensor.text_sensor_schema(text_sensor.TextSensor),
        # The last signed command and what the Pico said to it, e.g. "open, key 0: ok"
        cv.Optional(CONF_LAST_COMMAND): text_sensor.text_sensor_schema(
            text_sensor.TextSensor, entity_category=ENTITY_CATEGORY_DIAGNOSTIC
        ),
    }
)


async def to_code(config):
    hub = await cg.get_variable(config[CONF_GARAGENTOR_PICO_ID])
    if conf := config.get(CONF_STATUS):
        cg.add(hub.set_status_text_sensor(await text_sensor.new_text_sensor(conf)))
    if conf := config.get(CONF_LAST_COMMAND):
        cg.add(hub.set_last_command_text_sensor(await text_sensor.new_text_sensor(conf)))
