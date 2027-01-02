"""A publisher's article list. The list shows id, title and the author's name, nothing else."""

from django.db import models


class Tenant(models.Model):
    name = models.CharField(max_length=80)


class Author(models.Model):
    tenant = models.ForeignKey(Tenant, models.CASCADE)
    username = models.CharField(max_length=80)
    name = models.CharField(max_length=80)
    email = models.CharField(max_length=120)
    password = models.CharField(max_length=128)
    reset_token = models.CharField(max_length=64, null=True)


class Article(models.Model):
    author = models.ForeignKey(Author, models.CASCADE)
    title = models.CharField(max_length=120)
    body = models.TextField()


class Review(models.Model):
    article = models.ForeignKey(Article, models.CASCADE)
    title = models.CharField(max_length=120)
    rating = models.IntegerField()


class Comment(models.Model):
    article = models.ForeignKey(Article, models.CASCADE)
    author = models.ForeignKey(Author, models.CASCADE)
    text = models.CharField(max_length=400)
