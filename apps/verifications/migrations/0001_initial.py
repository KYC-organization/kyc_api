# Généré par Django 5.2.20 le 2026-12-21 08:03

import django.db.models.deletion
import django.db.models.functions.text
import django.utils.timezone
import uuid
from django.db import migrations, models


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        ('companies', '0002_seed_rbac'),
    ]

    operations = [
        migrations.CreateModel(
            name='Verification',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('environment', models.CharField(choices=[('sandbox', 'Sandbox'), ('live', 'Live')], max_length=16)),
                ('api_key_id', models.UUIDField()),
                ('mode', models.CharField(choices=[('extraction', 'Extraction'), ('verification', 'Verification')], max_length=16)),
                ('document_type', models.CharField(choices=[('national_id', 'National ID')], default='national_id', max_length=32)),
                ('country', models.CharField(default='TG', max_length=2)),
                ('external_reference', models.CharField(blank=True, default='', max_length=128)),
                ('status', models.CharField(choices=[('pending', 'Pending'), ('processing', 'Processing'), ('completed', 'Completed'), ('failed', 'Failed')], default='pending', max_length=16)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('expires_at', models.DateTimeField()),
                ('company', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='verifications', to='companies.company')),
            ],
            options={
                'ordering': ('-created_at',),
            },
        ),
        migrations.CreateModel(
            name='VerificationDocument',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('document_side', models.CharField(choices=[('front', 'Front'), ('back', 'Back')], max_length=16)),
                ('storage_key', models.CharField(max_length=255, unique=True)),
                ('content_type', models.CharField(max_length=64)),
                ('size_bytes', models.PositiveBigIntegerField()),
                ('sha256', models.CharField(max_length=64)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('verification', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='documents', to='verifications.verification')),
            ],
            options={
                'ordering': ('created_at',),
            },
        ),
        migrations.AddIndex(
            model_name='verification',
            index=models.Index(fields=['company', 'environment', 'created_at'], name='idx_verif_co_env_created'),
        ),
        migrations.AddIndex(
            model_name='verification',
            index=models.Index(fields=['company', 'environment', 'status'], name='idx_verif_co_env_status'),
        ),
        migrations.AddIndex(
            model_name='verification',
            index=models.Index(fields=['company', 'environment', 'external_reference'], name='idx_verif_co_env_extref'),
        ),
        migrations.AddIndex(
            model_name='verification',
            index=models.Index(fields=['expires_at'], name='idx_verif_expires_at'),
        ),
        migrations.AddConstraint(
            model_name='verification',
            constraint=models.CheckConstraint(condition=models.Q(('environment__in', ['sandbox', 'live'])), name='ck_verif_env_valid'),
        ),
        migrations.AddConstraint(
            model_name='verification',
            constraint=models.CheckConstraint(condition=models.Q(('mode__in', ['extraction', 'verification'])), name='ck_verif_mode_valid'),
        ),
        migrations.AddConstraint(
            model_name='verification',
            constraint=models.CheckConstraint(condition=models.Q(('document_type__in', ['national_id'])), name='ck_verif_doc_type_valid'),
        ),
        migrations.AddConstraint(
            model_name='verification',
            constraint=models.CheckConstraint(condition=models.Q(('status__in', ['pending', 'processing', 'completed', 'failed'])), name='ck_verif_status_valid'),
        ),
        migrations.AddConstraint(
            model_name='verification',
            constraint=models.CheckConstraint(condition=models.Q(('country', django.db.models.functions.text.Upper('country')), ('country__regex', '^[A-Z]{2}$')), name='ck_verif_country_upper'),
        ),
        migrations.AddConstraint(
            model_name='verification',
            constraint=models.CheckConstraint(condition=models.Q(('expires_at__gt', models.F('created_at'))), name='ck_verif_expires_after_created'),
        ),
        migrations.AddIndex(
            model_name='verificationdocument',
            index=models.Index(fields=['verification', 'created_at'], name='idx_verif_doc_verif_created'),
        ),
        migrations.AddConstraint(
            model_name='verificationdocument',
            constraint=models.UniqueConstraint(fields=('verification', 'document_side'), name='uq_verif_doc_verif_side'),
        ),
        migrations.AddConstraint(
            model_name='verificationdocument',
            constraint=models.CheckConstraint(condition=models.Q(('document_side__in', ['front', 'back'])), name='ck_verif_doc_side_valid'),
        ),
        migrations.AddConstraint(
            model_name='verificationdocument',
            constraint=models.CheckConstraint(condition=models.Q(('size_bytes__gt', 0)), name='ck_verif_doc_size_pos'),
        ),
        migrations.AddConstraint(
            model_name='verificationdocument',
            constraint=models.CheckConstraint(condition=models.Q(('sha256__regex', '^[0-9a-f]{64}$')), name='ck_verif_doc_sha256_hex'),
        ),
        migrations.AddConstraint(
            model_name='verificationdocument',
            constraint=models.CheckConstraint(condition=models.Q(('content_type__in', ('image/jpeg', 'image/png', 'image/webp'))), name='ck_verif_doc_mime_valid'),
        ),
    ]
