# The evaluation carries PAIN only (George, Q200, Q202c): likely exploitability and internet reachability are analysis
# records now (0007), so the two columns go. Pre-users, the grid is reloaded rather than migrated, as for 0002.

from django.db import migrations, models


class EvaluationsPresent(RuntimeError):
    """The database holds vdr_evaluation rows; this migration will not drop their columns from under them."""


def refuse_populated_evaluations(apps, schema_editor):
    """Refuse to migrate a database that holds any vdr_evaluation (req-fedramp-20x-vdr-evaluation-10).

    Dropping `likely_exploitable` and `internet_reachable` would lose what a method or a person stored there, and the
    retired `CITES_FACTOR_EVIDENCE` edges would be left behind with no declared type. Pre-users, the grid is reloaded
    rather than migrated (ruled 2026-11-13, Q198d), so the migration stops, changing nothing, and says what to do. An
    empty table (every fresh install, and the from-zero replay) passes. Runs first, before any schema change.
    """
    alias = schema_editor.connection.alias if schema_editor is not None else "default"
    evaluation = apps.get_model("fedramp_20x_vdr", "VdrEvaluation")
    count = evaluation.objects.using(alias).count()  # every row, tombstoned ones too
    if count:
        raise EvaluationsPresent(
            f"fedramp_20x_vdr 0008_evaluation_pain_only refuses to run: the database holds {count} vdr_evaluation "
            "row(s), whose likely_exploitable and internet_reachable columns this migration drops. Reload the grid "
            "instead of migrating it (pre-users ruling): stand the database up fresh, re-run the collectors, then "
            "re-import any person-made judgement as a network_reachability or likely_exploitability record."
        )


class Migration(migrations.Migration):

    dependencies = [
        ("fedramp_20x_vdr", "0007_analysis_records"),
    ]

    operations = [
        migrations.RunPython(refuse_populated_evaluations, migrations.RunPython.noop),
        migrations.RemoveField(model_name="vdrevaluation", name="likely_exploitable"),
        migrations.RemoveField(model_name="vdrevaluation", name="internet_reachable"),
        migrations.RemoveField(model_name="historicalvdrevaluation", name="likely_exploitable"),
        migrations.RemoveField(model_name="historicalvdrevaluation", name="internet_reachable"),
        # The scheme's help text no longer names `max` (Q198).
        migrations.AlterField(
            model_name="historicalvdrevaluation",
            name="scheme",
            field=models.CharField(
                blank=True,
                db_index=True,
                default="",
                help_text="The method that made this evaluation (`stackarmor`, `coalfire`). Part of the identity.",
                max_length=64,
            ),
        ),
        migrations.AlterField(
            model_name="vdrevaluation",
            name="scheme",
            field=models.CharField(
                blank=True,
                db_index=True,
                default="",
                help_text="The method that made this evaluation (`stackarmor`, `coalfire`). Part of the identity.",
                max_length=64,
            ),
        ),
    ]
