# Généré par Django 5.2.20 — champs, index et contraintes de traitement asynchrone (Phase 4).

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('companies', '0002_seed_rbac'),
        ('verifications', '0001_initial'),
    ]

    operations = [
        migrations.AddField(
            model_name='verification',
            name='completed_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='verification',
            name='documents_purged_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='verification',
            name='error_code',
            field=models.CharField(blank=True, default='', max_length=64),
        ),
        migrations.AddField(
            model_name='verification',
            name='failed_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='verification',
            name='processing_attempts',
            field=models.PositiveSmallIntegerField(default=0),
        ),
        migrations.AddField(
            model_name='verification',
            name='processing_started_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddIndex(
            model_name='verification',
            index=models.Index(fields=['status', 'created_at'], name='idx_verif_status_created'),
        ),
        migrations.AddIndex(
            model_name='verification',
            index=models.Index(fields=['status', 'processing_started_at'], name='idx_verif_status_started'),
        ),
        migrations.AddIndex(
            model_name='verification',
            index=models.Index(fields=['expires_at', 'documents_purged_at'], name='idx_verif_expires_purged'),
        ),
        migrations.AddConstraint(
            model_name='verification',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('status', 'pending'), _negated=True), models.Q(('completed_at__isnull', True), ('failed_at__isnull', True), ('error_code', '')), _connector='OR'), name='ck_verif_state_pending'),
        ),
        migrations.AddConstraint(
            model_name='verification',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('status', 'processing'), _negated=True), models.Q(('processing_started_at__isnull', False), ('completed_at__isnull', True), ('failed_at__isnull', True), ('error_code', '')), _connector='OR'), name='ck_verif_state_processing'),
        ),
        migrations.AddConstraint(
            model_name='verification',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('status', 'completed'), _negated=True), models.Q(('completed_at__isnull', False), ('failed_at__isnull', True), ('error_code', '')), _connector='OR'), name='ck_verif_state_completed'),
        ),
        migrations.AddConstraint(
            model_name='verification',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('status', 'failed'), _negated=True), models.Q(('failed_at__isnull', False), ('completed_at__isnull', True), models.Q(('error_code', ''), _negated=True)), _connector='OR'), name='ck_verif_state_failed'),
        ),
    ]
