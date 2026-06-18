from heaudit.registry import RuleRegistry


def register_builtin_rules(registry: RuleRegistry):
    from heaudit.checks import pip_law
    pip_law.register(registry)
    from heaudit.checks import ad_law
    ad_law.register(registry)
    from heaudit.checks import ai_law
    ai_law.register(registry)
    from heaudit.checks import wechat_rules
    wechat_rules.register(registry)
    from heaudit.checks import consumer_law
    consumer_law.register(registry)
    from heaudit.checks import specialty_law
    specialty_law.register(registry)
    from heaudit.checks import cybersecurity_law
    cybersecurity_law.register(registry)
    from heaudit.checks import data_security_law
    data_security_law.register(registry)
    from heaudit.checks import minor_protection_law
    minor_protection_law.register(registry)
    from heaudit.checks import internet_info_service
    internet_info_service.register(registry)
    from heaudit.checks import deep_synthesis
    deep_synthesis.register(registry)
    from heaudit.checks import content_ecology
    content_ecology.register(registry)
    from heaudit.checks import vision_check
    vision_check.register(registry)
