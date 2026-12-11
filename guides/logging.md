# File logging for Nexus Dashboard modules

Modules that call `setup_logging(module)` can write diagnostic messages to a file.
Create a JSON configuration on the host where the module executes and give the
module process the absolute path in `ND_LOGGING_CONFIG`. The process needs read
access to the configuration and write access to the log directory.

For example, save the following as `logging.json`. This example writes to
`nd.log` in the process's working directory. For playbooks, use an absolute
filename in a directory writable by the module.

```json
{
  "version": 1,
  "disable_existing_loggers": false,
  "handlers": {
    "file": {"class": "logging.FileHandler", "filename": "nd.log"}
  },
  "root": {"level": "DEBUG", "handlers": ["file"]}
}
```

Set the variable in the module's environment, for example in a playbook task:

```yaml
environment:
  ND_LOGGING_CONFIG: /absolute/path/to/logging.json
```

Omit the variable to use the default (logging disabled). Use file handlers
because Ansible uses module output to communicate results.

## Using the logger in collection code

With the collection installed, run this example from the directory containing
`logging.json`. It writes two records. The root handler receives messages from
the child logger through normal Python logging propagation.

```python
import logging
from ansible_collections.cisco.nd.plugins.module_utils.common.log import Log

settings = Log(config="logging.json")
settings.commit()
logger = logging.getLogger("nd.example")
logger.debug("first record")

settings.disable_logging()
logger.debug("while disabled")

settings.enable_logging()
logger.info("second record")
```

`commit()` applies the current `config` property. A path enables logging and
`None` disables it. To change files, set `settings.config` to the new path and
call `commit()` again. Enabling logging validates the JSON configuration
internally. Disabling logging replaces the root handlers with a null handler;
loggers with their own handlers can still write to them.
