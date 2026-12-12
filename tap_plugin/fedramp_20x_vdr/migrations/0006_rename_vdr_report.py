# The class name is the reverse accessor on Entity (BaseModel's related_name="%(class)s"), and fedramp_20x_ksi also
# has a VdrReport, so the two plugins could not be installed together (req-fedramp-20x-vdr-report-6). The type slug
# and the node table are declared, so neither moves; the history table is renamed with its rows.

from django.conf import settings
from django.db import migrations


class Migration(migrations.Migration):

    dependencies = [
        ("fedramp_20x_vdr", "0005_report_action"),
        ("tap_grid", "0004_batch_version_3"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.RenameModel(old_name="VdrReport", new_name="Fedramp20xVdrReport"),
        migrations.RenameModel(old_name="HistoricalVdrReport", new_name="HistoricalFedramp20xVdrReport"),
        migrations.AlterModelOptions(
            name="historicalfedramp20xvdrreport",
            options={
                "get_latest_by": ("history_date", "history_id"),
                "ordering": ("-history_date", "-history_id"),
                "verbose_name": "historical fedramp20x vdr report",
                "verbose_name_plural": "historical fedramp20x vdr reports",
            },
        ),
    ]
