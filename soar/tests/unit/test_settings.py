from soar.config.settings import settings


def test_every_settings_property_is_readable():
    for name, attr in vars(type(settings)).items():
        if isinstance(attr, property):
            getattr(settings, name)